//! Sending, admission, shared records and claims against the scripted Dispatch, with bob's
//! Dispatch as the counterparty's, and a neutral protocol with one collection.

use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::Policy;
use pubky_dispatch_core::ops::{Condition, KeyBundlePut, OpKind, RecordVersion, SignedOp};
use pubky_dispatch_core::records::{
    AppRecord, AppRecordBody, CLOCK_TOLERANCE_MS, DAY_MS, RemovedApp, RenewedCert,
    seal_bundle_parts,
};
use pubky_dispatch_core::scopes::Permission;
use serde_json::{Map, json};

use super::own_store::{entries, put_back};
use super::*;
use crate::app::{
    Alarm, AppError, AppEvent, ClaimOp, Collection, Delivery, IdentityRefresh, KeptReason,
    MAX_SEEN_MARK_BYTES, ObligationDeadline, OpBatch, OutgoingMessage, RecordContent, RecordRead,
    RecordTarget, Refusal, Unopened, WriteBase,
};
use crate::error::{StoreError, TransportError};
use crate::store::{Fault as StoreFault, FaultStore, StoreHandle};
use crate::testing::{DISPATCH_ORIGIN as ORIGIN, Fault, PeerDispatch, Router};
use crate::transport::Transport;

mod batches;
mod checked_writes;
mod claims;
pub(super) mod collection_index;
mod delete_forbidden;
mod full_limits;
mod held_records;
mod histories;
mod kept_copies;
mod own_writes;
mod permanent_records;
mod publication;
mod put_back_generations;
mod put_back_kept;
mod put_back_releases;
mod read_fresh;
mod record_deletions;
mod record_listings;
mod record_marks;
mod record_reads;
mod record_recovery;
mod record_renewals;
mod record_roles;
mod restore;
mod restored_sends;
mod scripted_dispatch;
mod seen_marks;
mod sending_admission;
mod writer_standing;

const HOUR: u64 = 3_600_000;

/// A neutral protocol: [`SampleProtocol`]'s kinds, `sample.resend` as its re-send kind, and
/// one collection, `sample.items`, whose values list item IDs. What an app has seen of a
/// record is the IDs it held; a write that drops one goes back on it.
#[derive(Default)]
pub(crate) struct ItemsProtocol {
    pub(crate) sample: SampleProtocol,
    /// Whether it holds back its messages.
    pub(crate) holds_back: std::sync::atomic::AtomicBool,
    /// Bytes added to each mark, and to each rule a regression gives.
    pub(crate) pad: std::sync::Mutex<usize>,
    /// Bytes added to the next marks, one each, ahead of `pad`.
    pub(crate) pads: std::sync::Mutex<std::collections::VecDeque<usize>>,
    /// What each newer write checked against a mark built on.
    pub(crate) bases: std::sync::Mutex<Vec<WriteBase>>,
    /// The collections in place of `sample.items` alone, when set.
    pub(crate) collections: std::sync::Mutex<Option<Vec<Collection>>>,
    /// Whether a delete goes back on what was seen, as for a protocol whose seen records
    /// are never let go.
    pub(crate) deletes_regress: std::sync::atomic::AtomicBool,
    /// Whether a note is filed ([`ItemsProtocol::file`]).
    pub(crate) files_notes: std::sync::atomic::AtomicBool,
    /// What happens while each of the next notes is filed, before its effect is sent.
    pub(crate) while_filing: Mutex<std::collections::VecDeque<Box<dyn FnOnce() + Send>>>,
    qualify_items: std::sync::atomic::AtomicBool,
    append_item_on_note: std::sync::atomic::AtomicBool,
    observe_values: std::sync::atomic::AtomicBool,
    observation_bytes: std::sync::atomic::AtomicUsize,
    observe_deletes: std::sync::atomic::AtomicBool,
    deletion_calls: std::sync::atomic::AtomicUsize,
    successor_calls: std::sync::atomic::AtomicUsize,
    end_mark_at_delete: std::sync::atomic::AtomicBool,
    hold_deletes: std::sync::atomic::AtomicBool,
    hold_deletes_without_value: std::sync::atomic::AtomicBool,
    /// Whether a delete held for its replacement keeps a receipt of the observation too.
    prepare_with_receipt: std::sync::atomic::AtomicBool,
    pending_publication: Mutex<Option<RecordVersion>>,
    put_back_time: Mutex<Option<u64>>,
    publish_records: std::sync::atomic::AtomicBool,
    replacement_value: Mutex<Option<Vec<u8>>>,
    observation_unavailable: std::sync::atomic::AtomicBool,
    /// Whether a delete fails a check of the protocol's own, seen or not.
    pub(crate) refuses_deletes: std::sync::atomic::AtomicBool,
    /// Whether the protocol forbids deleting records in its collections altogether.
    pub(crate) forbids_deletes: std::sync::atomic::AtomicBool,
    /// Whether the finished records of the protocol's collections move to history files.
    pub(crate) has_history: std::sync::atomic::AtomicBool,
    /// Whether only the records of sub-scopes have one.
    only_sub_histories: std::sync::atomic::AtomicBool,
    /// The collection of the history record, in place of `sample.history`.
    history_record: std::sync::Mutex<Option<Collection>>,
    /// Whether a value other than the one seen goes back on it: for a write that builds on what
    /// is held (`true`), or for one that doesn't.
    fixed_where_held: std::sync::Mutex<Option<bool>>,
    /// The item each receive step asks for in the history, and what it was told.
    asks_moved: std::sync::Mutex<Option<[u8; 32]>>,
    told_moved: std::sync::Mutex<Vec<crate::app::Moved>>,
    /// An item no write may hold, seen or not: a check of the protocol's own that a first
    /// write fails too.
    pub(crate) forbidden: std::sync::Mutex<Option<String>>,
    keep_receipts: std::sync::atomic::AtomicBool,
    read_previous: std::sync::atomic::AtomicBool,
    previous_must_be_empty: std::sync::atomic::AtomicBool,
    previous_read_count: std::sync::atomic::AtomicUsize,
    large_receipt: std::sync::atomic::AtomicBool,
    /// The records it was told to let go of, in order, each with what the files had of it.
    told_let_go: Mutex<Vec<([u8; 32], Vec<crate::app::FiledCopy>)>>,
    /// The bytes it writes back for each of them, like one that keeps a list of its records.
    list_bytes: std::sync::atomic::AtomicUsize,
}

pub(crate) fn items() -> Collection {
    Collection::new("sample.items", Policy::new("sample-a", &["sample-a"]))
}

pub(crate) fn value(ids: &[&str]) -> Vec<u8> {
    json!({ "items": ids }).to_string().into_bytes()
}

async fn put_items(app: &mut App, target: &RecordTarget, ids: &[&str]) {
    app.put_record(target, &value(ids), vec![])
        .await
        .unwrap_or_else(|error| {
            panic!(
                "app {:?} putting {ids:?} at {target:?}: {error:?}",
                app.app_id()
            )
        });
}

async fn held_ids(app: &App, key: &[u8; 32]) -> Vec<String> {
    let record = app
        .shared_record(key)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no held record for {key:?}"));
    ids(record.content.value())
}

pub(crate) fn ids(bytes: Option<&[u8]>) -> Vec<String> {
    bytes
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(b).ok())
        .and_then(|v| v["items"].as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect()
}

/// The key of what [`ItemsProtocol`] keeps beside the record at `key` until that is let go.
fn kept_beside(key: &[u8; 32]) -> Vec<u8> {
    [b"beside/".as_slice(), key].concat()
}

impl ItemsProtocol {
    /// File a note: one effect with a record for it and, but in reconcile mode, an attempt on a
    /// claim of its own. One that says `after` waits until another was filed.
    fn file(&self, message: &ReceivedMessage, cx: &mut crate::app::ReceiveContext<'_>) -> Outcome {
        if let Some(happens) = self.while_filing.lock().unwrap().pop_front() {
            happens();
        }
        let id = message.message.msg_id.as_str();
        if message.message.body["text"] == "after" && cx.local_get(b"filed").unwrap().is_none() {
            return Outcome::AwaitAdmission;
        }
        cx.put_record(
            &RecordTarget::new(items(), id.as_bytes()),
            &value(&[id]),
            vec![],
        )
        .unwrap();
        if !cx.reconcile_mode() {
            let mut claim = [7; 32];
            claim[..8].copy_from_slice(&message.seq.to_be_bytes());
            cx.claim(
                crate::app::ClaimOp::attempt(claim, 0, [4; 16], 3600, None),
                vec![],
                crate::app::ObligationDeadline::NoDeadline,
            )
            .unwrap();
        }
        cx.local(LocalWrite::Put {
            key: b"filed".to_vec(),
            value: id.as_bytes().to_vec(),
        })
        .unwrap();
        Outcome::Apply(Effect::default())
    }
}

impl Protocol for ItemsProtocol {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.sample.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.sample.sent_between_own_apps(kind)
    }

    fn may_send(&self, _: &crate::app::DeliveryView<'_>) -> Result<bool, crate::app::StoreFailure> {
        Ok(!self.holds_back.load(std::sync::atomic::Ordering::Relaxed))
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.sample.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        let mut kinds = self.sample.accepts(cert);
        if !kinds.is_empty() {
            kinds.push("sample.resend".into());
        }
        kinds
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.sample.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        if self.files_notes.load(std::sync::atomic::Ordering::Relaxed) {
            return self.file(message, cx);
        }
        if let Some(key) = &*self.asks_moved.lock().unwrap() {
            let told = cx.moved(&items().name, &items().policy, key, 0).unwrap();
            self.told_moved.lock().unwrap().push(told);
        }
        if self
            .append_item_on_note
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            let target = RecordTarget::new(items(), b"n1");
            let key = cx.record_key(&target).unwrap();
            let held = cx.record(&target).unwrap().unwrap();
            let seen = cx.record_seen(&key).unwrap().unwrap();
            assert_eq!(held.content.value(), Some(seen.as_slice()));
            assert!(!held.flagged && !held.not_taken && !held.divergent);
            assert!(matches!(
                cx.put_record(&target, &value(&["n1", "first"]), vec![]),
                Err(AppError::Refused(Refusal::Usage(_)))
            ));
            let condition = cx.record_condition(&key).unwrap();
            assert!(cx.write_held_record(&[0; 32], None, vec![]).is_err());
            cx.write_held_record(
                &key,
                Some(&value(&["n1", "first", "second", "third"])),
                vec![condition],
            )
            .unwrap();
            return Outcome::Apply(Effect::default());
        }
        self.sample.receive(message, cx)
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.sample.missed(missed)
    }

    fn adds_reply(&self, kind: &str) -> bool {
        kind != "sample.resend"
    }

    fn collections(&self) -> Vec<Collection> {
        self.collections
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| vec![items()])
    }

    fn qualify_record_mark(
        &self,
        input: &crate::app::RecordMarkContext<'_>,
        seen: Option<&[u8]>,
        value: &[u8],
    ) -> Option<Result<Vec<u8>, String>> {
        if !self
            .qualify_items
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            return None;
        }
        let items_seen = ids(Some(value));
        let result = match items_seen.first() {
            Some(name)
                if input
                    .record_key(&RecordTarget::new(items(), name.as_bytes()))
                    .ok()
                    == Some(input.key)
                    && items_seen.starts_with(&ids(seen)) =>
            {
                Ok(value.to_vec())
            }
            _ => Err("item names differ from the target or previously listed items".to_owned()),
        };
        Some(result)
    }

    fn observe_record(
        &self,
        observed: &crate::app::RecordObservation<'_>,
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.observe_values.load(Relaxed) || !observed.current || observed.record.divergent {
            return Ok(Vec::new());
        }
        let targets = [
            RecordTarget::new(items(), b"n1"),
            RecordTarget::new(items(), b"n2"),
        ];
        let Some(target) = targets
            .iter()
            .find(|target| observed.record.key == cx.record_key(target).unwrap())
        else {
            return Ok(Vec::new());
        };
        let signed = SignedOp::peek(observed.operation).unwrap();
        assert_eq!(signed.item_hash().unwrap(), observed.application.item_hash);
        assert_eq!(signed.body().app_id, Some(observed.record.writer));
        assert_eq!(observed.record.policy, target.collection.policy);
        assert!(observed.record.authenticated);
        let mut kept = ids(cx.local_get(b"accepted-items").unwrap().as_deref());
        let mut changed = false;
        for id in ids(observed.record.content.value()) {
            if !kept.contains(&id) {
                kept.push(id);
                changed = true;
            }
        }
        if !changed {
            return Ok(Vec::new());
        }
        let mut value = value(&kept.iter().map(String::as_str).collect::<Vec<_>>());
        value.resize(value.len() + self.observation_bytes.load(Relaxed), b' ');
        let mut transitions: Vec<Vec<String>> = cx
            .local_get(b"previous-items")
            .unwrap()
            .map(|v| serde_json::from_slice(&v).unwrap())
            .unwrap_or_default();
        transitions.push(ids(observed
            .previous
            .and_then(|prior| prior.content.value())));
        Ok(vec![
            LocalWrite::Put {
                key: b"accepted-items".to_vec(),
                value,
            },
            LocalWrite::Put {
                key: b"previous-items".to_vec(),
                value: serde_json::to_vec(&transitions).unwrap(),
            },
        ])
    }

    fn mark_ends_at_delete(&self, collection: &str) -> bool {
        collection == items().name && self.end_mark_at_delete.load(SeqCst)
    }

    fn history_of(&self, collection: &str, policy: &Policy) -> Option<crate::app::History> {
        let sub_scope = pubky_dispatch_core::scopes::split(&policy.read_scope).and_then(|s| s.1);
        if matches!(collection, "sample.history" | "sample.closed")
            || (sub_scope.is_none() && self.only_sub_histories.load(SeqCst))
        {
            return None;
        }
        let own = |policy: &Policy| {
            let scopes: Vec<_> = policy.write_scopes.iter().map(String::as_str).collect();
            let policy = Policy::new(&policy.read_scope, &scopes).permanent(None);
            Collection::new("sample.history", policy)
        };
        let collections = self.collections.lock().unwrap();
        let named = collections.iter().flatten();
        let record = named
            .into_iter()
            .find(|collection| collection.name == "sample.history")
            .filter(|collection| collection.family == crate::app::PolicyFamily::Fixed)
            .cloned()
            .unwrap_or_else(|| own(policy));
        let other = self.history_record.lock().unwrap().clone();
        let record = other.unwrap_or(record);
        self.has_history.load(SeqCst).then(|| crate::app::History {
            record: RecordTarget::new(record, b""),
            folder: sub_scope.map_or("/priv/sample/history/".into(), |sub| {
                format!("/priv/sample/history/{sub}/")
            }),
        })
    }

    fn delete_forbidden(&self, collection: &str) -> bool {
        let _ = collection;
        self.forbids_deletes.load(SeqCst)
    }

    fn record_lifetime_ended(
        &self,
        record: &crate::app::RecordMarkContext<'_>,
        version: RecordVersion,
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        assert_eq!(record.collection.name, items().name);
        if self.observation_unavailable.load(SeqCst) {
            return Err(crate::app::StoreFailure::unavailable(
                crate::error::StoreError::Unavailable,
            ));
        }
        let mut value = lifetime_version(version);
        if self.large_receipt.load(SeqCst) {
            value.resize(crate::app::MAX_STEP_LOCAL_BYTES + 1, 0);
        }
        if cx.local_get(&record.key).unwrap().as_ref() == Some(&value) {
            return Ok(Vec::new());
        }
        Ok(vec![LocalWrite::Put {
            key: record.key.to_vec(),
            value,
        }])
    }

    fn record_let_go(
        &self,
        record: &crate::app::RecordMarkContext<'_>,
        filed: &[crate::app::FiledCopy],
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        let told = (record.key, filed.to_vec());
        self.told_let_go.lock().unwrap().push(told);
        let key = kept_beside(&record.key);
        let Some(mut value) = cx.local_get(&key).unwrap() else {
            return Ok(Vec::new());
        };
        if self.observation_unavailable.load(SeqCst) {
            return Err(crate::app::StoreFailure::unavailable(
                crate::error::StoreError::Unavailable,
            ));
        }
        if self.large_receipt.load(SeqCst) {
            value.resize(crate::app::MAX_STEP_LOCAL_BYTES + 1, 0);
            return Ok(vec![LocalWrite::Put { key, value }]);
        }
        let mut writes = vec![LocalWrite::Delete { key }];
        let list = self.list_bytes.load(SeqCst);
        writes.extend((list > 0).then(|| LocalWrite::Put {
            key: b"list".to_vec(),
            value: vec![1; list],
        }));
        Ok(writes)
    }

    fn record_seen(&self, _: &str, seen: Option<&[u8]>, value: Option<&[u8]>) -> Option<Vec<u8>> {
        let mut all = ids(seen);
        for id in ids(value) {
            if !all.contains(&id) {
                all.push(id);
            }
        }
        let all: Vec<&str> = all.iter().map(String::as_str).collect();
        let mut mark = super::shared_flows::value(&all);
        let pad = self.pads.lock().unwrap().pop_front();
        let pad = pad.unwrap_or(*self.pad.lock().unwrap());
        mark.extend(std::iter::repeat_n(b' ', pad));
        Some(mark)
    }

    fn record_put_back_successor(
        &self,
        deletion: &crate::app::RecordDeletion<'_>,
        successor: &crate::app::RecordSuccessor<'_>,
        _: &crate::app::ReceiveContext<'_>,
    ) -> Result<crate::app::PutBackSuccessor, crate::app::StoreFailure> {
        self.successor_calls.fetch_add(1, SeqCst);
        let current = ids(Some(successor.value));
        let covered = *self.pending_publication.lock().unwrap() != Some(deletion.version)
            && deletion
                .exact_value
                .is_some_and(|v| ids(Some(v)).iter().all(|id| current.contains(id)));
        Ok(if covered {
            crate::app::PutBackSuccessor::Covered
        } else if self.publish_records.load(SeqCst)
            && let Some(prior) = deletion.exact_value
            && deletion.exact_version_authenticated
        {
            let mut merged: serde_json::Value = serde_json::from_slice(successor.value).unwrap();
            let items = merged["items"].as_array_mut().unwrap();
            for id in ids(Some(prior)).into_iter().map(serde_json::Value::String) {
                if !items.contains(&id) {
                    items.push(id);
                }
            }
            crate::app::PutBackSuccessor::Merge {
                value: merged.to_string().into_bytes(),
            }
        } else {
            crate::app::PutBackSuccessor::Wait
        })
    }

    fn record_put_back(
        &self,
        deletion: &crate::app::RecordDeletion<'_>,
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Option<crate::app::PutBack>, crate::app::StoreFailure> {
        self.deletion_calls.fetch_add(1, SeqCst);
        *self.put_back_time.lock().unwrap() = deletion.base.written_at_ms;
        if self.publish_records.load(SeqCst)
            && deletion.original_in_current_generation
            && deletion.exact_version_authenticated
            && let Some(value) = deletion.exact_value
        {
            return Ok(Some(crate::app::PutBack::Write {
                value: self
                    .replacement_value
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| value.to_vec()),
                observed: vec![],
            }));
        }
        if (self.hold_deletes.load(SeqCst) && deletion.exact_value.is_some())
            || self.hold_deletes_without_value.load(SeqCst)
        {
            let observed = if self.prepare_with_receipt.load(SeqCst) {
                vec![LocalWrite::Put {
                    key: b"prepared".to_vec(),
                    value: deletion.item_hash.to_vec(),
                }]
            } else {
                vec![]
            };
            return Ok(Some(crate::app::PutBack::Prepare { observed }));
        }
        if !self.observe_deletes.load(SeqCst) {
            return Ok(None);
        }
        if self.observation_unavailable.load(SeqCst) {
            return Err(crate::app::StoreFailure::unavailable(
                crate::error::StoreError::Unavailable,
            ));
        }
        let mut receipts: Vec<serde_json::Value> = cx
            .local_get(b"delete receipts")
            .unwrap()
            .map(|v| serde_json::from_slice(&v).unwrap())
            .unwrap_or_default();
        if self.large_receipt.load(SeqCst) {
            return Ok(Some(crate::app::PutBack::Observe {
                observed: vec![LocalWrite::Put {
                    key: b"oversize".to_vec(),
                    value: vec![1; crate::app::MAX_STEP_LOCAL_BYTES + 1],
                }],
            }));
        }
        receipts.push(json!({"key": deletion.key, "hash": deletion.item_hash, "writer":deletion.writer,
            "version": [deletion.version.generation, deletion.version.version], "page": deletion.page_time_ms,
            "seen": deletion.seen.map(|v| String::from_utf8_lossy(v)), "value": deletion.exact_value.map(|v|String::from_utf8_lossy(v)),
            "policy": deletion.policy.is_some(), "original": deletion.original_in_current_generation, "dated": deletion.exact_version_authenticated}));
        Ok(Some(crate::app::PutBack::Observe {
            observed: vec![LocalWrite::Put {
                key: b"delete receipts".to_vec(),
                value: serde_json::to_vec(&receipts).unwrap(),
            }],
        }))
    }

    fn restore_layer(
        &self,
        layer: Option<&crate::app::ProtocolLayer>,
        restoring: &crate::app::RestoreContext<'_>,
    ) -> Result<Vec<LocalWrite>, String> {
        let mut writes = self.sample.restore_layer(layer, restoring)?;
        if self.read_previous.load(SeqCst) {
            for record in restoring.previous_records_of("sample.items") {
                let record = record.map_err(|e| e.to_string())?;
                self.previous_read_count.fetch_add(1, SeqCst);
                if self.previous_must_be_empty.load(SeqCst) {
                    return Err("the destination unexpectedly supplied records".into());
                }
                writes.push(LocalWrite::Put {
                    key: record.key.to_vec(),
                    value: serde_json::to_vec(&json!({"value":record.content.value(), "writer":record.writer,
                        "version":[record.version.generation,record.version.version], "authenticated":record.authenticated,
                        "divergent":record.divergent,"doubtful":record.doubtful})).unwrap(),
                });
            }
        }
        if self.keep_receipts.load(SeqCst) {
            for (key, value) in restoring
                .previous_local_scan(b"delete receipts")
                .map_err(|e| e.to_string())?
            {
                writes.push(LocalWrite::Put { key, value });
            }
        }
        Ok(writes)
    }

    fn record_regression(
        &self,
        _: &str,
        seen: Option<&[u8]>,
        value: Option<&[u8]>,
        base: WriteBase,
    ) -> Option<String> {
        let is_fixed = *self.fixed_where_held.lock().unwrap() == Some(base.held);
        self.bases.lock().unwrap().push(base);
        let Some(value) = value else {
            return ((seen.is_some() && self.deletes_regress.load(SeqCst))
                || self.refuses_deletes.load(SeqCst))
            .then(|| "sample: a record seen was deleted".to_owned());
        };
        let held = ids(Some(value));
        if let Some(forbidden) = self.forbidden.lock().unwrap().as_ref()
            && held.contains(forbidden)
        {
            return Some("sample: a forbidden item".to_owned());
        }
        if is_fixed && ids(seen) != held {
            return Some("sample: a record changed".to_owned());
        }
        let pad = "\u{e9}".repeat(*self.pad.lock().unwrap());
        ids(seen)
            .iter()
            .any(|id| !held.contains(id))
            .then(|| format!("sample: an item seen was dropped{pad}"))
    }
}

const ALL_PERMISSIONS: [Permission; 5] = Permission::ALL;

/// Alice's world, bob's Dispatch, and a router between them.
struct Setup {
    w: World,
    peer: Arc<PeerDispatch>,
    protocol: Arc<ItemsProtocol>,
    router: Arc<Router>,
}

impl Setup {
    fn new() -> Self {
        let w = World::new();
        let peer = PeerDispatch::new(
            identity("bob"),
            PEER_ORIGIN,
            Arc::clone(&w.clock),
            Arc::clone(&w.homeserver),
        );
        peer.add_app(
            "shop",
            &AppSpec::new(&["sample-a"]),
            &["sample.note", "sample.resend"],
            false,
        )
        .unwrap();
        let router = Arc::new(Router::new());
        router.add_dispatch(ORIGIN, &w.dispatch);
        router.add(PEER_ORIGIN, peer.transport());
        Self {
            w,
            peer,
            protocol: Arc::new(ItemsProtocol::default()),
            router,
        }
    }

    fn env_on(&self, store: Arc<dyn StateStore>) -> AppEnv {
        self.w
            .signer
            .env_with(store, Arc::clone(&self.router) as Arc<dyn Transport>)
    }

    fn env(&self) -> AppEnv {
        self.env_on(Arc::clone(&self.w.store) as Arc<dyn StateStore>)
    }

    /// The signer approves `keys` with `permissions`.
    fn approve(&self, keys: &AppKeys, permissions: &[Permission]) -> JoinRequest {
        let app = AppSpec::new(&["sample-a"]).with_permissions(permissions);
        self.w.signer.approve(keys, &app).unwrap()
    }

    async fn join_with(&self, name: &str, permissions: &[Permission]) -> App {
        let request = self.approve(&app_keys(name), permissions);
        App::join(self.env(), self.protocol.clone(), World::config(), request)
            .await
            .unwrap()
    }

    async fn join(&self, name: &str) -> App {
        self.join_with(name, &ALL_PERMISSIONS).await
    }

    fn load(&self, app_id: [u8; 16]) -> impl Future<Output = Result<App, AppError>> {
        App::load(self.env(), self.protocol.clone(), World::config(), app_id)
    }

    fn restore_in_place(
        &self,
        backup: &crate::app::AppBackup,
    ) -> impl Future<Output = Result<App, AppError>> {
        App::restore(self.env(), self.protocol.clone(), World::config(), backup)
    }

    fn restore_fresh(
        &self,
        backup: &crate::app::AppBackup,
    ) -> impl Future<Output = Result<App, AppError>> {
        App::restore(
            self.env_on(Arc::new(MemoryStore::new())),
            self.protocol.clone(),
            World::config(),
            backup,
        )
    }

    fn note(&self, text: &str) -> OutgoingMessage {
        let mut body = Map::new();
        body.insert("text".into(), json!(text));
        OutgoingMessage::new(self.w.bob.public(), "sample.note", body)
    }

    #[track_caller]
    fn send_shop_note(&self, shop: [u8; 16], recipient: [u8; 16], text: &str) -> (u64, Message) {
        self.peer
            .send_to(
                &self.w.dispatch,
                shop,
                "sample.note",
                json!({ "text": text }),
                &[recipient],
            )
            .unwrap()
    }

    #[track_caller]
    fn sign_renewal(
        &self,
        earlier: &AppCert,
        renewed: &AppCert,
        until: u64,
    ) -> (IdentityDoc, IdentityDoc) {
        let opened = self
            .w
            .signer
            .sign_next(|body| list_renewal(body, earlier, renewed, None))
            .unwrap();
        let closed = self
            .w
            .signer
            .sign_next(|body| list_renewal(body, earlier, renewed, Some(until)))
            .unwrap();
        (opened, closed)
    }

    #[track_caller]
    fn deliver_renewal(
        &self,
        target_app_id: [u8; 16],
        renewed: &AppCert,
        (opened, closed): &(IdentityDoc, IdentityDoc),
    ) {
        self.w
            .dispatch
            .signer_op(OpKind::CertPut {
                target_app_id,
                cert: renewed.signed().clone(),
            })
            .unwrap();
        self.w.dispatch.deliver_identity(opened).unwrap();
        self.w.dispatch.deliver_identity(closed).unwrap();
    }

    fn reply_grants(&self, pubky: &[u8; 32]) -> usize {
        self.w
            .dispatch
            .applied()
            .iter()
            .filter(|op| {
                matches!(op.body().kind, OpKind::AllowPut { pubky: p, reason: PeerReason::Reply }
                         if p == *pubky)
            })
            .count()
    }

    fn log(&self) -> Vec<String> {
        self.router.log()
    }

    fn target(&self, natural: &str) -> RecordTarget {
        RecordTarget::new(items(), natural.as_bytes())
    }
}

fn accepted(delivery: &Delivery) -> bool {
    matches!(delivery, Delivery::Accepted { .. })
}

fn position(log: &[String], what: &str) -> usize {
    log.iter()
        .position(|line| line.contains(what))
        .unwrap_or_else(|| panic!("{what} isn't in {log:?}"))
}

/// Revoke `phone` at the Dispatch and publish the next `identity.json` without it, listing it
/// in `removed` (Dispatch spec 12.2).
fn remove_app(s: &Setup, phone: [u8; 16]) -> IdentityDoc {
    s.w.dispatch.revoke(phone).unwrap();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != phone);
        body.removed.push(RemovedApp {
            app_id: phone,
            distrust_from: START,
        })
    })
}

fn uncheckable(events: &[AppEvent], key: &[u8; 32]) -> bool {
    events.iter().any(|e| {
        matches!(
            e,
            AppEvent::RecordUncheckable { key: k, mark_bytes, .. }
                if k == key && *mark_bytes > MAX_SEEN_MARK_BYTES as u64
        )
    })
}

fn lose_service(s: &Setup, generation: u64) {
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = generation + 1;
                body.recovery_from = Some(generation);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
}

async fn record_after_one_loss(
    s: &Setup,
) -> (App, App, RecordTarget, crate::app::RecordApplication) {
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    reader.receive_known(None).await.unwrap();
    let held = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert!(held.record.authenticated);
    assert_eq!(held.record.version, original.version);
    assert_eq!(held.application.generation, 1);
    lose_service(s, 1);
    writer.refresh_identity().await.unwrap();
    writer.receive_known(None).await.unwrap();
    let current = writer
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.installed_version, original.version);
    assert_eq!(current.application.generation, 2);
    assert_eq!(current.application.item_hash, held.application.item_hash);
    (writer, reader, target, current)
}

async fn take_record_answer(
    app: &mut App,
    target: &RecordTarget,
    answer: &crate::client::answers::RecordAnswer,
) {
    let read = read_record_answer(app, target, answer).await;
    assert_eq!(read, crate::app::records::WriteRead::Equal);
}

/// Take `answer` and say how the client placed it.
async fn read_record_answer(
    app: &mut App,
    target: &RecordTarget,
    answer: &crate::client::answers::RecordAnswer,
) -> crate::app::records::WriteRead {
    let at = crate::app::records::CurrentAt::Answer(RecordVersion::new(
        answer.head.generation,
        answer.head.seq,
    ));
    let mut tx = app.tx().unwrap();
    let read = app
        .take_view(
            &answer.view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &answer.view.key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    app.commit(tx).await.unwrap();
    read
}

async fn signed_record_base(app: &mut App, target: &RecordTarget) -> RecordVersion {
    let op = app
        .record_op(target, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    let batch = app.sign_ops(vec![op], None).unwrap();
    let OpKind::RecordPut(put) = &batch.ops()[0].body().kind else {
        panic!("expected a record write");
    };
    put.expected_version
}

async fn stored_record(app: &App, key: &[u8; 32]) -> Value {
    app.reader()
        .get(&crate::app::records::record_key_of(key))
        .await
        .unwrap()
        .unwrap()
}

/// The phone holds the wallet's second write; the Dispatch's record of the first is returned,
/// for [`show_older`] to show it again.
async fn older_write_held() -> (
    Setup,
    App,
    App,
    RecordTarget,
    crate::app::SharedRecord,
    crate::testing::HeldRecord,
) {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    let older = s.w.dispatch.record(&key).unwrap();
    put_items(&mut wallet, &target, &["a", "b"]).await;
    phone.receive_known(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.authenticated);
    // The held write shown again reads as fresh, never as an older one.
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    (s, wallet, phone, target, held, older)
}

/// The Dispatch shows `older` as the record's current write, with its proof when `proven`.
fn show_older(
    s: &Setup,
    app: &App,
    target: &RecordTarget,
    older: crate::testing::HeldRecord,
    proven: bool,
) {
    let key = app.record_key(target).unwrap();
    let mut inner = s.w.dispatch.lock();
    inner.shared.records.insert(key, older);
    inner.shared.hide_proofs = !proven;
}

/// The Dispatch's view of `key`, as `GET /records/{key}` answers `app` (Dispatch wire 7.4.9).
async fn raw_view(app: &App, key: &[u8; 32]) -> serde_json::Value {
    use pubky_dispatch_core::enc::{b64, pubky_id};
    let path = format!(
        "/v1/{}/records/{}",
        pubky_id(&app.own_identity().identity()),
        b64(key)
    );
    let request = app
        .client
        .sign_request(
            "GET",
            &path,
            Vec::new(),
            None,
            crate::transport::TimeoutClass::Bulk,
        )
        .unwrap();
    serde_json::from_slice(&app.client.send(request).await.unwrap().body).unwrap()
}

async fn assert_refused_version(app: &App, key: &[u8; 32]) {
    let held = app.shared_record(key).await.unwrap().unwrap();
    assert!(!held.version.is_none());
    assert!(held.flagged && !held.not_taken);
    assert_eq!(held.content, RecordContent::Unreadable(Unopened::Refused));
    assert!(app.record_seen(key).await.unwrap().is_none());
}

/// `name` joins with `scopes` and every Dispatch permission.
async fn join_scoped(s: &Setup, name: &str, scopes: &[&str]) -> App {
    let app = AppSpec::new(scopes).with_permissions(&ALL_PERMISSIONS);
    let request = s.w.signer.approve(&app_keys(name), &app).unwrap();
    App::join(s.env(), s.protocol.clone(), World::config(), request)
        .await
        .unwrap()
}

fn split_role_target(s: &Setup) -> RecordTarget {
    let collection = Collection::new(
        "sample.items",
        Policy::new("sample-a", &["sample-update"])
            .with_create_scope("sample-create")
            .permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![collection.clone()]);
    RecordTarget::new(collection, b"shared")
}

/// An editor can update this record. Only the creator can create or delete it.
async fn delete_scoped_record() -> (Setup, App, App, RecordTarget) {
    let s = Setup::new();
    let collection = Collection::new(
        "sample.items",
        Policy::new("sample-a", &["sample-a"])
            .with_create_scope("sample-c")
            .with_delete_scope("sample-c"),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![collection.clone()]);
    let target = RecordTarget::new(collection, b"shared");
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    put_items(&mut creator, &target, &["original"]).await;
    phone.read_record_fresh(&target).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    assert_eq!(held_ids(&phone, &key).await, ["original"]);
    (s, creator, phone, target)
}

/// A certificate renewing `name`'s with `scopes`, issued now.
fn renewal_of(s: &Setup, name: &str, scopes: &[&str]) -> AppCert {
    let app = AppSpec::new(scopes).with_permissions(&ALL_PERMISSIONS);
    crate::testing::issue_cert(&s.w.alice, &app_keys(name), &app, s.w.clock.now_ms()).unwrap()
}

/// The signer renews `name`'s certificate with `scopes` and stores it at the Dispatch with the
/// key bundle made for it (Dispatch wire 3.8 step 1). Returns it.
fn renewed_cert(s: &Setup, name: &str, scopes: &[&str]) -> AppCert {
    let renewed = renewal_of(s, name, scopes);
    let target_app_id = renewed.app_id();
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let epoch = s.w.dispatch.identity_doc().unwrap().data_epoch();
    let mut batch = vec![OpKind::CertPut {
        target_app_id,
        cert: renewed.signed().clone(),
    }];
    for part in seal_bundle_parts(&s.w.alice, &renewed, 1, epoch, &has_keys).unwrap() {
        batch.push(OpKind::KeyBundlePut(KeyBundlePut {
            target_app_id,
            bundle: part.bundle,
            first_epoch: part.first_epoch,
            last_epoch: part.last_epoch,
        }));
    }
    s.w.dispatch.signer_batch(batch).unwrap();
    renewed
}

/// [`renewed_cert`], whose key bundle the Dispatch doesn't have.
fn renewed_cert_alone(s: &Setup, name: &str, scopes: &[&str]) -> AppCert {
    let renewed = renewal_of(s, name, scopes);
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: renewed.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    renewed
}

/// The `identity.json` change that lists `renewed` in place of `earlier`, with `earlier` in
/// `renewed` and `until` as given (Dispatch wire 3.3, 3.8 step 2 and "Reductions").
pub(super) fn list_renewal(
    body: &mut IdentityBody,
    earlier: &AppCert,
    renewed: &AppCert,
    until: Option<u64>,
) {
    let app_id = renewed.app_id();
    body.apps.retain(|app| app.app_id != app_id);
    body.apps.push(ListedApp {
        app_id,
        cert: renewed.hash(),
    });
    body.renewed.retain(|entry| entry.app_id != app_id);
    body.renewed.push(RenewedCert {
        app_id,
        cert: earlier.hash(),
        until,
    });
}

/// Stop at the key read a bundle on the page calls for, before the page is saved
/// (spec 3.5, 8.2). The request still goes to the service that got it.
fn read_to_keys<'a>(
    s: &Setup,
    app: &'a mut App,
) -> crate::transport::BoxFuture<'a, Result<crate::app::ReceiveReport, AppError>> {
    use std::sync::atomic::{AtomicBool, Ordering};

    use crate::transport::{BoxFuture, Request, Response};
    use futures_util::FutureExt;

    struct PauseAtKeys(Arc<ScriptedDispatch>, Arc<AtomicBool>);

    impl Transport for PauseAtKeys {
        fn sleep(&self, _: u64) -> BoxFuture<'static, ()> {
            Box::pin(std::future::pending())
        }

        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            Box::pin(async move {
                while request.path_and_query.ends_with("/keys") && !self.1.load(Ordering::SeqCst) {
                    tokio::task::yield_now().await;
                }
                self.0.handle(&request)
            })
        }
    }

    store_parts_for(s, app.cert());
    let goes_on = Arc::new(AtomicBool::new(false));
    let pauses = PauseAtKeys(s.w.dispatch.clone(), Arc::clone(&goes_on));
    s.router.add(ORIGIN, Arc::new(pauses));
    let mut read = Box::pin(app.receive(None));
    assert!(read.as_mut().now_or_never().is_none());
    assert!(s.log().last().unwrap().ends_with("/keys"));
    goes_on.store(true, Ordering::SeqCst);
    s.router.add_dispatch(ORIGIN, &s.w.dispatch);
    read
}

#[track_caller]
fn assert_no_flagged_rules(events: &[AppEvent]) {
    assert!(flagged_rules(events).is_empty(), "{events:?}");
}

/// The rules of the `WriteFlagged` events among `events`.
fn flagged_rules(events: &[AppEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::WriteFlagged { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .collect()
}

/// The signer stores the key bundle made for `cert` over every epoch so far.
fn store_parts_for(s: &Setup, cert: &AppCert) {
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let epoch = s.w.dispatch.identity_doc().unwrap().data_epoch();
    for part in seal_bundle_parts(&s.w.alice, cert, 1, epoch, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: cert.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
}

/// The `GET /records/{key}` requests in `log`.
fn record_reads(log: &[String]) -> Vec<String> {
    log.iter()
        .filter(|line| line.starts_with("GET ") && line.contains("/records/"))
        .cloned()
        .collect()
}

const CLAIM: [u8; 32] = [5; 32];

const ATTEMPT: [u8; 16] = [6; 16];

/// Write `op` with its answer lost: the Dispatch took it, and the batch is kept.
async fn lost(s: &Setup, app: &mut App, op: ClaimOp) {
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = app
        .write_claim(op, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
}

/// The wallet writes `n1` under its first certificate, which is then renewed and the
/// renewal closed; the wallet takes the renewal. Returns the wallet, the record's key and
/// the earlier certificate.
async fn own_write_under_a_closed_renewal(s: &Setup) -> (App, RecordTarget, [u8; 32], AppCert) {
    write_under_a_renewal_closed_to(s, &["sample-a", "sample-c"]).await
}

/// As [`own_write_under_a_closed_renewal`], with a renewed certificate holding `scopes`.
async fn write_under_a_renewal_closed_to(
    s: &Setup,
    scopes: &[&str],
) -> (App, RecordTarget, [u8; 32], AppCert) {
    let mut wallet = join_scoped(s, "wallet", &["sample-a", "sample-c"]).await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(s, "wallet", scopes);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let renewal_docs = s.sign_renewal(&earlier, &renewed, until);
    s.deliver_renewal(wallet.app_id(), &renewed, &renewal_docs);
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (wallet, target, key, earlier)
}

/// A record in `sample.items`, written by the phone; the record's key, as text.
async fn phone_record(s: &Setup, phone: &mut App) -> String {
    let target = s.target("n1");
    put_items(phone, &target, &["a"]).await;
    pubky_dispatch_core::enc::b64(&phone.record_key(&target).unwrap())
}

/// The wallet and the phone at data epoch 2, the phone holding its key and the wallet not;
/// the phone writes `n1` sealed at epoch 2, and the wallet reads it from the feed.
async fn record_at_a_new_epoch(s: &Setup, wallet: &mut App, phone: &mut App) -> [u8; 32] {
    wallet.receive_known(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(s, &phone.cert().clone());
    phone.receive_known(None).await.unwrap();
    let target = s.target("n1");
    put_items(phone, &target, &["a"]).await;
    phone.record_key(&target).unwrap()
}

/// The key of `target`'s record, created by `app` and then deleted.
async fn created_and_deleted(app: &mut App, target: &RecordTarget) -> [u8; 32] {
    put_items(app, target, &["a"]).await;
    app.delete_record(target, vec![]).await.unwrap();
    app.record_key(target).unwrap()
}

/// `app` reads its feed and moves its cursor at the Dispatch past what it read.
async fn read_on(app: &mut App) {
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
}

/// `app`'s write of `value` at `target`, whose delete the Dispatch forgot: the first write
/// names the delete and is refused with nothing current, and the next creates the record
/// (Dispatch spec 10.3).
async fn put_over_a_forgotten_delete(
    app: &mut App,
    target: &RecordTarget,
    value: &[u8],
) -> crate::app::SharedRecord {
    let refused = app.put_record(target, value, vec![]).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
    app.put_record(target, value, vec![]).await.unwrap()
}

fn held_at_dispatch(s: &Setup, key: &[u8; 32]) -> bool {
    s.w.dispatch.lock().shared.records.contains_key(key)
}

/// How many times the protocol was handed the message `msg_id`.
fn handed(s: &Setup, msg_id: &str) -> usize {
    s.protocol
        .sample
        .received
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, id, _)| id == msg_id)
        .count()
}

/// An app on a store that can fail, joined and read to the end of its feed.
async fn join_with_faults(s: &Setup) -> (App, Arc<FaultStore>) {
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut app = App::join(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    app.receive_known(None).await.unwrap();
    (app, store)
}

/// A store whose commits that put a held record fail once, after `pass` of them went
/// through, while armed.
struct FailingRecordCommit {
    inner: MemoryStore,
    armed: std::sync::Mutex<Option<u32>>,
}

impl StateStore for FailingRecordCommit {
    fn get(&self, ns: &str, key: &[u8]) -> Result<Option<Vec<u8>>, crate::error::StoreError> {
        self.inner.get(ns, key)
    }

    fn scan(
        &self,
        ns: &str,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: u32,
    ) -> Result<Vec<crate::store::KeyValue>, crate::error::StoreError> {
        self.inner.scan(ns, prefix, after, limit)
    }

    fn commit(&self, batch: crate::store::WriteBatch) -> Result<(), crate::error::StoreError> {
        let puts_record = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Put { key, .. } if key.starts_with(b"rec/"))
        });
        if puts_record {
            let mut armed = self.armed.lock().unwrap();
            match *armed {
                Some(0) => {
                    *armed = None;
                    return Err(crate::error::StoreError::Unavailable);
                }
                Some(pass) => *armed = Some(pass - 1),
                None => {}
            }
        }
        self.inner.commit(batch)
    }

    fn acquire(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
    ) -> Result<crate::store::AcquireOutcome, crate::store::StoreError> {
        self.inner.acquire(ns, owner)
    }

    fn commit_if(
        &self,
        ns: &str,
        owner: crate::store::StoreOwner,
        batch: crate::store::WriteBatch,
    ) -> Result<crate::store::CommitOutcome, crate::store::StoreError> {
        let puts_record = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Put { key, .. } if key.starts_with(b"rec/"))
        });
        if puts_record {
            let mut armed = self.armed.lock().unwrap();
            match *armed {
                Some(0) => {
                    *armed = None;
                    return Err(crate::error::StoreError::Unavailable);
                }
                Some(pass) => *armed = Some(pass - 1),
                None => {}
            }
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

async fn deletion_receipts(app: &App) -> Vec<serde_json::Value> {
    app.protocol_get("sample", b"delete receipts")
        .await
        .unwrap()
        .map(|v| serde_json::from_slice(&v).unwrap())
        .unwrap_or_default()
}

async fn unread_deletion(
    s: &Setup,
    original: &[u8],
) -> (App, App, RecordTarget, [u8; 32], RecordVersion) {
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("collection item");
    writer.put_record(&target, original, vec![]).await.unwrap();
    read_on(&mut reader).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    let deleted = writer.delete_record(&target, vec![]).await.unwrap();
    let evidence = writer.shared_evidence().await.unwrap();
    let hash = SignedOp::peek(
        &evidence
            .ops
            .iter()
            .find(|op| {
                SignedOp::peek(&op.op).is_ok_and(
                    |p| matches!(&p.body().kind, OpKind::RecordPut(put) if put.key == deleted.key),
                )
            })
            .unwrap()
            .op,
    )
    .unwrap()
    .item_hash()
    .unwrap();
    (writer, reader, target, hash, deleted.version)
}

async fn scoped_deletion_backup(hold: bool) -> (Setup, App, App, crate::app::AppBackup) {
    let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
    let backup = Box::pin(observe_deletion(
        &s,
        &mut writer,
        &mut reader,
        &target,
        hold,
    ))
    .await;
    (s, writer, reader, backup)
}

async fn observe_deletion(
    s: &Setup,
    writer: &mut App,
    reader: &mut App,
    target: &RecordTarget,
    hold: bool,
) -> crate::app::AppBackup {
    let key = writer.record_key(target).unwrap();
    let revision = s.w.dispatch.record(&key).unwrap().revision;
    read_on(reader).await;
    s.w.clock.advance_ms(HOUR);
    writer
        .delete_record(
            target,
            vec![Condition::RecordCurrent {
                key,
                revision,
                deleted: false,
            }],
        )
        .await
        .unwrap();
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.hold_deletes.store(hold, SeqCst);
    s.protocol.prepare_with_receipt.store(hold, SeqCst);
    s.protocol.observation_unavailable.store(!hold, SeqCst);
    read_on(reader).await;
    let backup = reader.backup_layered().await.unwrap();
    assert_eq!(backup.put_backs.len(), usize::from(hold));
    assert_eq!(backup.deletions.len(), usize::from(!hold));
    backup
}

fn remove_with_closure(s: &Setup, cert: &AppCert, until: u64, distrust_from: u64) -> IdentityDoc {
    let app_id = cert.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from,
        });
        body.renewed.push(RenewedCert {
            app_id,
            cert: cert.hash(),
            until: Some(until),
        });
    })
}

impl Setup {
    async fn join_publishing_wallet(&self) -> App {
        let request = self.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
        let config = AppConfig {
            publishes_record: true,
            ..World::config()
        };
        App::join(self.env(), self.protocol.clone(), config, request)
            .await
            .unwrap()
    }

    async fn stall_listing_for_key(&self, app: &mut App) {
        app.receive(None).await.unwrap();
        app.state.scope_keys.keys.clear();
        let mut tx = app.tx().unwrap();
        tx.delete_prefix("scope/").unwrap();
        app.commit(tx).await.unwrap();
        self.w.dispatch.push_missed(3, START, START + 1);
        app.receive(None).await.unwrap();
    }

    async fn fail_record_delivery(&self, app: &mut App) {
        self.w.clock.advance_ms(1_000);
        self.w.dispatch.fail_next(Fault::Unreachable {
            path: "/ops".into(),
            after: 0,
        });
        let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
        app.set_protocol_member("sample", Some(member), None)
            .await
            .unwrap_err();
    }
}

/// Another device of the wallet took `renewed` and put its record carrying it, so the
/// wallet's feed shows the renewal's `cert.put` only as a stub: the wallet takes it from its
/// record in the directory at a read's start.
fn renewal_another_device_took(s: &Setup, earlier: &AppCert, renewed: &AppCert) {
    s.w.next_doc(|body| list_renewal(body, earlier, renewed, None));
    let accepts = s.protocol.accepts(renewed);
    let record = AppRecordBody::new(renewed, accepts, s.w.clock.now_ms());
    let record = AppRecord::sign(&app_keys("wallet"), record).unwrap();
    s.w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: record.signed().clone(),
            },
        )
        .unwrap();
}

/// Whether `events` hold a flagged write of `key` by `writer`.
fn flagged_by(events: &[AppEvent], key: &[u8; 32], writer: [u8; 16]) -> bool {
    events.iter().any(|e| {
        matches!(e, AppEvent::WriteFlagged { key: k, writer: w, .. } if k == key && *w == writer)
    })
}

fn lifetime_version(version: RecordVersion) -> Vec<u8> {
    serde_json::to_vec(&[version.generation, version.version]).unwrap()
}

/// [`earlier_cert_view`] for the tests beside this module.
pub(super) async fn phone_with_an_earlier_cert_view()
-> (World, Arc<Router>, App, RecordTarget, [u8; 32]) {
    let (s, phone, target, key) = earlier_cert_view().await;
    (s.w, s.router, phone, target, key)
}

/// What [`earlier_cert_view_read_with_the_directory`] reads, not read yet.
async fn earlier_cert_view() -> (Setup, App, RecordTarget, [u8; 32]) {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, _, _, earlier) = own_write_under_a_closed_renewal(&s).await;
    let target = s.target("n2");
    put_items(&mut wallet, &target, &["b"]).await;
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(earlier.signed().clone());
    phone.refresh_identity().await.unwrap();
    (s, phone, target, key)
}

/// A collection of the neutral protocol under a permanent policy naming no generation
/// (Dispatch spec 10.3.1).
fn kept_items() -> Collection {
    Collection::new(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    )
}

/// Give the reader the signed operation beside the chained stub, without a receipt.
async fn read_chained_record(
    s: &Setup,
    reader: &mut App,
    seq: u64,
) -> Result<crate::app::records::WriteRead, AppError> {
    let item =
        s.w.dispatch
            .lock()
            .items
            .iter()
            .find_map(|stored| match stored {
                crate::testing::Item::Chain {
                    seq: at,
                    item,
                    stub,
                    item_type,
                    ..
                } if *at == seq => Some(crate::client::answers::ChainItem {
                    seq,
                    item: item.clone(),
                    stub: stub.clone(),
                    item_type: *item_type,
                    proof: None,
                }),
                _ => None,
            })
            .unwrap();
    let envelope = pubky_dispatch_core::chain::ChainEnvelope::parse(&item.stub.envelope).unwrap();
    let mut tx = reader.tx().unwrap();
    let read = reader
        .feed_record_write(&item, &envelope, envelope.server_time, &mut tx)
        .await?;
    reader.commit(tx).await?;
    Ok(read)
}

#[track_caller]
fn assert_dropped_uncertain(status: &Option<crate::app::KeptBatchStatus>) {
    assert!(
        matches!(
            status,
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Uncertain,
                ..
            })
        ),
        "{status:?}"
    );
}

fn replacement_at<'a>(
    app: &'a App,
    key: &[u8; 32],
) -> Option<&'a super::super::put_back::RecordHold> {
    app.state
        .put_backs
        .values()
        .find(|hold| hold.observation.key == *key)
}

async fn delete_for_put_back(s: &Setup) -> (App, App, RecordTarget, u64) {
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("protected");
    put_items(&mut writer, &target, &["trusted"]).await;
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    let deleted = writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut writer).await;
    (writer, reader, target, deleted.version.version)
}

/// A phone that held a delete, and puts the record back at its next read, for the tests beside
/// this module.
pub(super) async fn phone_owing_a_put_back() -> (World, App, RecordTarget) {
    let s = Setup::new();
    let (_writer, mut phone, target, _) = delete_for_put_back(&s).await;
    read_on(&mut phone).await;
    assert_eq!(phone.state.put_backs.len(), 1);
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    (s.w, phone, target)
}

/// The service is lost, and the identity goes on at another one, whose feed starts again:
/// generation 2.
fn lose_to_another_service(s: &Setup) -> Arc<crate::testing::ScriptedDispatch> {
    use super::moves::{NEXT, next_key, publish_at};
    s.w.clock.advance_ms(60_000);
    let signing = next_key();
    let next = crate::testing::ScriptedDispatch::recovering(
        &s.w.alice,
        signing.to_bytes(),
        Arc::clone(&s.w.clock),
        2,
        1,
    )
    .unwrap();
    s.router.add_dispatch(NEXT, &next);
    publish_at(
        &s.w,
        &next,
        pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
        2,
        Some(1),
    );
    s.w.dispatch.lock().not_hosted_unpinned = true;
    next
}

/// The account's service key changes in place at its origin: generation 2, the same
/// service, its records and their proofs kept.
fn change_the_key_in_place(s: &Setup) -> Arc<crate::testing::ScriptedDispatch> {
    change_the_key_again(s, &s.w.dispatch, 2)
}

/// The key of `from` changes in place again, to `generation`.
fn change_the_key_again(
    s: &Setup,
    from: &crate::testing::ScriptedDispatch,
    generation: u64,
) -> Arc<crate::testing::ScriptedDispatch> {
    let key = ed25519_dalek::SigningKey::from_bytes(&seed(&format!(
        "service/change/put-back/{generation}"
    )));
    let changed = from.change_key_into(key.to_bytes());
    s.router.add_dispatch(ORIGIN, &changed);
    super::moves::publish_at(
        &s.w,
        &changed,
        pubky_dispatch_core::records::Inbox::new(ORIGIN, key.verifying_key().to_bytes()),
        generation,
        None,
    );
    changed
}

/// Reads `app` up to `reads` times, its events gathered; an error ends a read only.
async fn read_put_back_events(app: &mut App, reads: usize) -> Vec<AppEvent> {
    let mut events = Vec::new();
    for _ in 0..reads {
        if let Ok(report) = app.receive_known(None).await {
            events.extend(report.events);
        }
    }
    events
}

fn ended_by_generation_count(events: &[AppEvent], key: &[u8; 32]) -> usize {
    events
        .iter()
        .filter(|e| {
            matches!(e, AppEvent::PutBackRefused { key: k, reason, .. }
            if k == key && reason == "generation_changed")
        })
        .count()
}

/// The account moves to the next service at generation 2, the old one frozen: the next
/// one imports its records, cursors and chain.
fn move_frozen(s: &Setup) -> Arc<crate::testing::ScriptedDispatch> {
    use super::moves::{NEXT, freeze_for, next_key, publish_at};
    let key = next_key();
    s.w.dispatch.freeze(&freeze_for(&s.w, &key, 2)).unwrap();
    let next = s.w.dispatch.import_into(key.to_bytes());
    s.router.add_dispatch(NEXT, &next);
    publish_at(
        &s.w,
        &next,
        pubky_dispatch_core::records::Inbox::new(NEXT, key.verifying_key().to_bytes()),
        2,
        None,
    );
    next
}

/// Acknowledge every duty event `app` holds for the sample protocol.
async fn ack_all(app: &mut App) {
    let last = app
        .unacknowledged_events_for("sample")
        .await
        .unwrap()
        .iter()
        .filter_map(AppEvent::id)
        .next_back();
    if let Some(last) = last {
        app.ack_events_for("sample", last).await.unwrap();
    }
}

/// A reader whose replacement of the deleted record went at generation 1: the protocol
/// answers with a write, and the Dispatch answers as `fault` says.
async fn replacement_sent(
    faults: Vec<Fault>,
) -> (Setup, App, RecordTarget, u64, [u8; 32], [u8; 16]) {
    let s = Setup::new();
    let (writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
    drop(writer);
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    for fault in faults {
        s.w.dispatch.fail_next(fault);
    }
    let _ = reader.receive_known(None).await;
    let pending = replacement_at(&reader, &key)
        .and_then(|hold| hold.pending.clone())
        .unwrap();
    assert!(pending.kept_ms.is_some());
    let batch_id = crate::client::Batch::from_body(pending.body.clone())
        .unwrap()
        .id()
        .unwrap();
    (s, reader, target, deleted, key, batch_id)
}

fn remove_put_back_scope(s: &Setup, reader: &App) -> AppCert {
    let earlier = reader.cert();
    s.w.clock.advance_ms(DAY_MS);
    let renewed = renewal_of(s, "phone", &["sample-c"]);
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, earlier, &renewed, None))
            .unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: reader.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    renewed
}

fn waits_count(events: &[AppEvent], key: &[u8; 32]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if k == key))
        .count()
}
