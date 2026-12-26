//! Sending, admission, shared records and claims against the scripted Dispatch, with bob's
//! Dispatch as the counterparty's, and a neutral protocol with one collection.

use std::sync::Arc;

use pubky_dispatch_core::admission::PeerReason;
use pubky_dispatch_core::claims::{Basis, ClaimStatus, ClaimView, RECONCILIATION_MS};
use pubky_dispatch_core::envelope::parse_header;
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::ident::{Policy, invite_code_hash};
use pubky_dispatch_core::message::MessagePlaintext;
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
    Alarm, AppError, AppEvent, ClaimOp, Collection, DOC_CACHE_MS, Delivery, IdentityRefresh,
    KeptReason, MAX_REGRESSION_REASON_BYTES, MAX_SEEN_MARK_BYTES, ObligationDeadline, OpBatch,
    OutgoingMessage, RecordContent, RecordRead, RecordTarget, Refusal, UNDELIVERABLE_QUICK_MS,
    UNDELIVERABLE_RETRY_MS, UndeliverableReason, Unopened, WriteBase, claim_conflict,
};
use crate::error::{StoreError, TransportError};
use crate::store::StoreHandle;
use crate::store::{Fault as StoreFault, FaultStore};
use crate::testing::DISPATCH_ORIGIN as ORIGIN;
use crate::testing::{Fault, PeerDispatch, Router};
use crate::transport::Transport;

pub(super) mod collection_index;
mod full_limits;
mod histories;
mod kept_copies;
mod seen_marks;

const HOUR: u64 = 3_600_000;

/// A neutral protocol: [`SampleProtocol`]'s kinds, `sample.resend` as its re-send kind, and
/// one collection, `sample.items`, whose values list item IDs. What an app has seen of a
/// record is the IDs it held; a write that drops one goes back on it.
#[derive(Default)]
pub(crate) struct ItemsProtocol {
    pub(crate) sample: SampleProtocol,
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
}

pub(crate) fn items() -> Collection {
    Collection::new("sample.items", Policy::new("sample-a", &["sample-a"]))
}

pub(crate) fn value(ids: &[&str]) -> Vec<u8> {
    json!({ "items": ids }).to_string().into_bytes()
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
        collection == items().name
            && self
                .end_mark_at_delete
                .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn history_of(&self, collection: &str, policy: &Policy) -> Option<crate::app::History> {
        let sub_scope = pubky_dispatch_core::scopes::split(&policy.read_scope).and_then(|s| s.1);
        if matches!(collection, "sample.history" | "sample.closed")
            || (sub_scope.is_none()
                && self
                    .only_sub_histories
                    .load(std::sync::atomic::Ordering::SeqCst))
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
        self.has_history
            .load(std::sync::atomic::Ordering::SeqCst)
            .then(|| crate::app::History {
                record: RecordTarget::new(record, b""),
                folder: sub_scope.map_or("/priv/sample/history/".into(), |sub| {
                    format!("/priv/sample/history/{sub}/")
                }),
            })
    }

    fn delete_forbidden(&self, collection: &str) -> bool {
        let _ = collection;
        self.forbids_deletes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    fn record_lifetime_ended(
        &self,
        record: &crate::app::RecordMarkContext<'_>,
        version: RecordVersion,
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        use std::sync::atomic::Ordering::SeqCst;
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
        cx: &crate::app::ReceiveContext<'_>,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        use std::sync::atomic::Ordering::SeqCst;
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
        Ok(vec![LocalWrite::Delete { key }])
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
        self.successor_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let current = ids(Some(successor.value));
        let covered = *self.pending_publication.lock().unwrap() != Some(deletion.version)
            && deletion
                .exact_value
                .is_some_and(|v| ids(Some(v)).iter().all(|id| current.contains(id)));
        Ok(if covered {
            crate::app::PutBackSuccessor::Covered
        } else if self
            .publish_records
            .load(std::sync::atomic::Ordering::SeqCst)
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
        use std::sync::atomic::Ordering::SeqCst;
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
        if self.read_previous.load(std::sync::atomic::Ordering::SeqCst) {
            for record in restoring.previous_records_of("sample.items") {
                let record = record.map_err(|e| e.to_string())?;
                self.previous_read_count
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if self
                    .previous_must_be_empty
                    .load(std::sync::atomic::Ordering::SeqCst)
                {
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
        if self.keep_receipts.load(std::sync::atomic::Ordering::SeqCst) {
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
            return ((seen.is_some()
                && self
                    .deletes_regress
                    .load(std::sync::atomic::Ordering::SeqCst))
                || self
                    .refuses_deletes
                    .load(std::sync::atomic::Ordering::SeqCst))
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

    fn note(&self, text: &str) -> OutgoingMessage {
        let mut body = Map::new();
        body.insert("text".into(), json!(text));
        OutgoingMessage::new(self.w.bob.public(), "sample.note", body)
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

// -------------------------------------------------------------------------------------
// Sending

#[tokio::test]
async fn test_send_first_message_adds_the_reply_grant_before_sending() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let bob = s.w.bob.public();
    let joined = s.log().len();
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id.clone()]);
    assert_eq!(s.reply_grants(&bob), 1);
    // The entry, then the own identity.json at bob's Dispatch, then the append.
    let log = s.log().split_off(joined);
    let entry = position(&log, &format!("POST {ORIGIN}"));
    let peers = position(&log, &format!("PUT {PEER_ORIGIN}"));
    let append = position(&log, &format!("POST {PEER_ORIGIN}"));
    assert!(entry < peers && peers < append, "{log:?}");
    // A later message adds no second entry.
    let (second, delivery) = app.send(s.note("again")).await.unwrap();
    assert!(accepted(&delivery));
    assert_eq!(s.reply_grants(&bob), 1);
    assert_eq!(s.peer.received(), vec![msg_id, second]);
}

#[tokio::test]
async fn test_send_resend_kind_adds_no_reply_grant() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut message = s.note("asking");
    message.kind = "sample.resend".into();
    let (_, delivery) = app.send(message).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.reply_grants(&s.w.bob.public()), 0);
}

#[tokio::test]
async fn test_send_without_reply_add_writes_no_entry() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let (_, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery));
    assert_eq!(s.reply_grants(&s.w.bob.public()), 0);
}

#[tokio::test]
async fn test_send_stale_key_checks_the_record_and_seals_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (first, _) = app.send(s.note("one")).await.unwrap();
    // Bob rotates; the cached directory still names the old key.
    s.peer.rotate(0).unwrap();
    let (second, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![first, second]);
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    let new_kid = inner.apps[0].receive_keys[1].0.kid;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![new_kid]
    );
    let appends = inner
        .requests
        .iter()
        .filter(|(m, r)| m == "POST" && r == "inbox")
        .count();
    // One for the first message, two for the second: refused, then sealed again.
    assert_eq!(appends, 3);
}

#[tokio::test]
async fn test_send_stale_key_with_an_older_record_is_not_sealed_to() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.rotate(0).unwrap();
    app.send(s.note("one")).await.unwrap();
    // A stale_key answer offering the key of n 0, after n 1 was seen: ignored.
    let (old, app_id) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].receive_keys[0].1.clone(),
            inner.apps[0].cert.app_id(),
        )
    };
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": pubky_dispatch_core::enc::zbase32_encode(&app_id),
                                    "record": old } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let current = inner.apps[0].receive_keys[1].0.kid;
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![current]
    );
}

#[tokio::test]
async fn test_send_stale_key_naming_an_app_twice_reads_the_directory_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    let (record, app_id) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].receive_keys[0].1.clone(),
            pubky_dispatch_core::enc::zbase32_encode(&inner.apps[0].cert.app_id()),
        )
    };
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": app_id, "record": record },
                                  { "app_id": app_id, "record": record } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    // Nothing is taken from it: the directory is read again (Dispatch wire 7.6).
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "GET directory", "POST inbox"],
        "{routes:?}"
    );
}

/// The peer's app registers a new receive key and the service forgets the old one, as after a
/// recovery in place: it answers with `unknown_kids` alone.
fn forget_the_first_key(s: &Setup) {
    s.peer.rotate(0).unwrap();
    s.peer.lock().apps[0].receive_keys.remove(0);
}

#[tokio::test]
async fn test_send_stale_key_naming_only_unknown_kids_reads_the_directory_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    forget_the_first_key(&s);
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    // The answer names no app: the directory gives the key to seal to (Dispatch wire 7.6).
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "GET directory", "POST inbox"],
        "{routes:?}"
    );
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![inner.apps[0].receive_keys[0].0.kid]
    );
}

#[tokio::test]
async fn test_send_stale_key_with_the_current_record_reads_no_directory() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    s.peer.rotate(0).unwrap();
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let routes = s.peer.routes();
    assert_eq!(routes, vec!["POST inbox", "POST inbox"], "{routes:?}");
}

#[tokio::test]
async fn test_directory_naming_an_app_twice_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    {
        let mut inner = s.peer.lock();
        let copy = crate::testing::PeerApp {
            keys: inner.apps[1].keys.clone(),
            cert: inner.apps[1].cert.clone(),
            record: inner.apps[1].record.clone(),
            receive_keys: inner.apps[1].receive_keys.clone(),
            since: inner.apps[1].since,
        };
        inner.apps.push(copy);
    }
    // None of it is used, not even the app listed once: the message waits for a directory
    // read again later (Dispatch wire 7.4.10).
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    assert!(s.peer.received().is_empty());
    s.peer.lock().apps.pop();
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_added_app_joins_the_recipients_after_stale_key() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    let till = s
        .peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(parse_header(last).unwrap().kids().count(), 2);
    assert!(inner.apps.iter().any(|a| a.cert.app_id() == till));
}

#[tokio::test]
async fn test_send_identity_needed_delivers_then_retries() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    // Bob's Dispatch dropped its copy of alice's identity.json.
    s.peer.lock().peers.clear();
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let routes = s.peer.routes();
    assert_eq!(
        routes,
        vec!["POST inbox", "PUT peers", "POST inbox"],
        "{routes:?}"
    );
}

#[tokio::test]
async fn test_send_identity_needed_twice_stays_queued_then_goes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for _ in 0..2 {
        s.peer.fail_next(
            "inbox",
            ErrorCode::IdentityNeeded,
            json!({ "version": null }),
        );
    }
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    assert!(s.peer.received().is_empty());
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_refused_for_good_is_failed_not_retried() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.fail_next("inbox", ErrorCode::TooLarge, json!(null));
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(
        matches!(delivery, Delivery::Failed { failed_at_ms, .. } if failed_at_ms == s.w.clock.now_ms()),
        "{delivery:?}"
    );
    s.w.clock.advance_ms(1000);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.failed, vec![msg_id.clone()]);
    // The time it was refused, not the time it was last read.
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Failed { failed_at_ms, .. }) if failed_at_ms == s.w.clock.now_ms() - 1000
    ));
    assert!(s.peer.received().is_empty());
    // Forgotten, plaintext and all, after the retention of sent messages.
    s.w.clock.advance_ms(29 * DAY_MS);
    assert_eq!(
        app.flush_outbox().await.unwrap().failed,
        vec![msg_id.clone()]
    );
    s.w.clock.advance_ms(2 * DAY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert!(report.failed.is_empty(), "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
}

#[tokio::test]
async fn test_send_refused_for_good_is_failed_at_the_refusal_not_the_queueing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let msg_id = app.queue(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(1000);
    s.peer.fail_next("inbox", ErrorCode::TooLarge, json!(null));
    app.flush_outbox().await.unwrap();
    s.w.clock.advance_ms(1000);
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Failed { failed_at_ms, .. }) if failed_at_ms == s.w.clock.now_ms() - 1000
    ));
}

/// `403 not_current` and `403 cert_expired` are about the sender's own certificate, not the
/// recipient: the message stays queued, says so, apart from `403 not_admitted`, and goes
/// once a renewal makes the certificate current again (Dispatch spec 11).
#[tokio::test]
async fn test_send_sender_not_current_is_queued_with_its_reason() {
    for code in [ErrorCode::NotCurrent, ErrorCode::CertExpired] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        let first = s.w.clock.now_ms();
        s.peer.fail_next("inbox", code, json!(null));
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: Some(at),
                    undeliverable_reason: Some(UndeliverableReason::NotCurrent),
                    ..
                } if at == first
            ),
            "{delivery:?}"
        );
        // Accepted once the certificate is current again: the reason goes with the wait.
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.done, vec![msg_id.clone()]);
        assert!(matches!(
            app.delivery(&msg_id).await.unwrap(),
            Some(Delivery::Accepted { .. })
        ));
    }
}

/// A recipient its Dispatch doesn't host may come back: the message stays queued as after `403
/// not_admitted`, goes once it is hosted again, and otherwise the protocol is told in the end.
#[tokio::test]
async fn test_send_to_an_identity_not_hosted_is_queued_then_told_after_30_days() {
    for comes_back in [true, false] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        let first = s.w.clock.now_ms();
        let gone = |s: &Setup| {
            let current = pubky_dispatch_core::http::not_hosted_current();
            s.peer.fail_next("peers", ErrorCode::NotFound, current);
        };
        gone(&s);
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: Some(at),
                    undeliverable_reason: Some(UndeliverableReason::NotHosted),
                    ..
                } if at == first
            ),
            "{delivery:?}"
        );
        app.take_events();
        for _ in 2..crate::app::UNDELIVERABLE_TRIES {
            s.w.clock
                .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
            gone(&s);
            let report = app.flush_outbox().await.unwrap();
            assert_eq!(report.queued, vec![msg_id.clone()]);
        }
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        if comes_back {
            let report = app.flush_outbox().await.unwrap();
            assert_eq!(report.done, vec![msg_id.clone()], "{report:?}");
            assert_eq!(s.peer.received(), vec![msg_id]);
            continue;
        }
        gone(&s);
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.undelivered, vec![msg_id.clone()], "{report:?}");
        assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
        let events = app.take_events();
        assert!(
            events.iter().any(|e| matches!(
                e,
                AppEvent::MessageUndelivered { msg_id: m, resend: false, .. } if *m == msg_id
            )),
            "{events:?}"
        );
    }
}

/// The own Dispatch saying it doesn't host the identity ends no message to the own apps: nobody
/// reads the own `identity.json` for that message to confirm it, and the app follows its own
/// service by itself.
#[tokio::test]
async fn test_send_to_the_own_apps_not_hosted_stays_queued() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let _shop = s.join("shop").await;
    app.refresh_own_apps().await.unwrap();
    let notice = OutgoingMessage::new(s.w.alice.public(), "sample.notice", Map::new());
    let msg_id = app.queue(notice).await.unwrap();
    for _ in 0..=crate::app::UNDELIVERABLE_TRIES {
        s.w.dispatch.fail_next(Fault::Error {
            path: "directory".into(),
            code: ErrorCode::NotFound,
            current: pubky_dispatch_core::http::not_hosted_current(),
        });
        let _ = app.flush_message(&msg_id).await.unwrap();
        let delivery = app.delivery(&msg_id).await.unwrap();
        assert!(
            matches!(
                delivery,
                Some(Delivery::Queued {
                    undeliverable_since_ms: None,
                    undeliverable_reason: None,
                    ..
                })
            ),
            "{delivery:?}"
        );
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    }
}

#[tokio::test]
async fn test_send_not_admitted_stays_queued_and_goes_once_admitted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let first = s.w.clock.now_ms();
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(
        matches!(
            delivery,
            Delivery::Queued {
                undeliverable_since_ms: Some(at),
                undeliverable_reason: Some(UndeliverableReason::NotAdmitted),
                ..
            } if at == first
        ),
        "{delivery:?}"
    );
    // A later try answered the same keeps the time of the first.
    s.w.clock.advance_ms(HOUR);
    assert_eq!(
        app.flush_outbox().await.unwrap().queued,
        vec![msg_id.clone()]
    );
    assert!(matches!(
        app.delivery(&msg_id).await.unwrap(),
        Some(Delivery::Queued { undeliverable_since_ms: Some(at), .. }) if at == first
    ));
    assert!(s.peer.received().is_empty());
    // Bob adds alice as a kept peer: the same message goes.
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(HOUR);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()]);
    assert_eq!(s.peer.received(), vec![msg_id]);
}

/// How many requests bob's Dispatch had.
fn asked_of_bob(s: &Setup) -> usize {
    let log = s.log();
    log.iter().filter(|line| line.contains(PEER_ORIGIN)).count()
}

/// Whether a flush asks bob's Dispatch for anything.
async fn flush_asks_bob(s: &Setup, app: &mut App) -> bool {
    let before = asked_of_bob(s);
    app.flush_outbox().await.unwrap();
    asked_of_bob(s) > before
}

/// A message bob's Dispatch refused for the first time a while ago, and again just now.
async fn refused_for_a_while(s: &Setup, app: &mut App) -> String {
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS - 1);
    assert!(flush_asks_bob(s, app).await);
    s.w.clock.advance_ms(1);
    assert!(!flush_asks_bob(s, app).await);
    msg_id
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_often_at_first_then_hourly() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    // Every flush of the first minutes tries it.
    for _ in 1..5 {
        s.w.clock.advance_ms(60_000);
        assert!(flush_asks_bob(&s, &mut app).await);
    }
    // Then those an hour after its last try.
    for _ in 0..3 {
        s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS - 1);
        assert!(!flush_asks_bob(&s, &mut app).await);
        s.w.clock.advance_ms(1);
        assert!(flush_asks_bob(&s, &mut app).await);
    }
    // It stays queued meanwhile, and goes once bob admits alice.
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id], "{report:?}");
}

/// The first flush past a message's replay deadline ends it, also within the hour after its
/// last try, and asks its recipient nothing. A message has one once it may have been delivered.
#[tokio::test]
async fn test_flush_outbox_ends_a_refused_message_at_its_replay_deadline() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer
        .fail_next("inbox", ErrorCode::Unavailable, json!(null));
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.peer.lock().admitted = Some(Default::default());
    assert!(flush_asks_bob(&s, &mut app).await);
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    assert!(!flush_asks_bob(&s, &mut app).await);
    let record = app.outbox_record(&msg_id).await.unwrap();
    let deadline = record.replay_until_ms().unwrap();
    s.w.clock.set_ms(deadline);
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.w.clock.set_ms(deadline + 1);
    let before = asked_of_bob(&s);
    let report = app.flush_outbox().await.unwrap();
    assert!(report.queued.is_empty(), "{report:?}");
    assert_eq!(asked_of_bob(&s), before);
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_after_each_load() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    refused_for_a_while(&s, &mut app).await;
    let app_id = app.app_id();
    drop(app);
    for _ in 0..2 {
        let mut app = App::load(s.env(), s.protocol.clone(), World::config(), app_id)
            .await
            .unwrap();
        assert!(flush_asks_bob(&s, &mut app).await);
        assert!(!flush_asks_bob(&s, &mut app).await);
    }
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_its_recipient_writes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    refused_for_a_while(&s, &mut app).await;
    let shop = s.peer.apps()[0].cert.app_id();
    let body = json!({ "text": "hello" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
        .unwrap();
    assert!(!flush_asks_bob(&s, &mut app).await);
    app.receive(None).await.unwrap();
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
    // So does one whose effect the app sends again, its first answer lost.
    let body = json!({ "text": "hello again" });
    s.peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
        .unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(app.receive(None).await.is_err());
    assert!(!flush_asks_bob(&s, &mut app).await);
    app.receive(None).await.unwrap();
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_message_once_the_own_certificate_is_renewed() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    refused_for_a_while(&s, &mut app).await;
    let earlier = app.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    app.receive(None).await.unwrap();
    assert_eq!(app.cert().hash(), renewed.hash());
    assert!(flush_asks_bob(&s, &mut app).await);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

/// A call that sends to the recipient makes its try whatever the time, and no older message
/// goes along. Once one is taken, the others are due, right after it and without the call.
#[tokio::test]
async fn test_flush_message_tries_a_refused_message_at_once() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let first = refused_for_a_while(&s, &mut app).await;
    let before = asked_of_bob(&s);
    app.flush_message(&first).await.unwrap();
    assert!(asked_of_bob(&s) > before);
    assert!(!flush_asks_bob(&s, &mut app).await);
    let (second, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.peer.lock().admitted = None;
    let (third, delivery) = app.send(s.note("three")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![third.clone()]);
    let refused = [first.clone(), second.clone()];
    assert_eq!(app.messages_to_send(), refused.into());
    assert!(flush_asks_bob(&s, &mut app).await);
    assert_eq!(s.peer.received(), vec![third, first, second]);
    assert!(!flush_asks_bob(&s, &mut app).await);
}

/// Refused messages that a flush leaves out cost it no request and no commit, and open no lane
/// to their recipient.
#[tokio::test]
async fn test_flush_outbox_leaves_twenty_refused_messages_out_without_a_request() {
    let s = Setup::new();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let env = s.env_on(store.clone());
    let mut app = App::join(env, s.protocol.clone(), World::config(), request)
        .await
        .unwrap();
    s.peer.lock().admitted = Some(Default::default());
    let mut refused = Vec::new();
    for n in 0..20 {
        s.w.clock.advance_ms(1);
        refused.push(app.send(s.note(&format!("n{n}"))).await.unwrap().0);
    }
    // Whose Dispatches lack the own `identity.json` is noted then.
    app.flush_outbox().await.unwrap();
    // The last one's first minutes are over too.
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    // A copy older than 10 minutes would have bob's `identity.json` read.
    s.w.clock.advance_ms(DOC_CACHE_MS);
    let before = s.log();
    let reads = s.w.homeserver.identity_reads(&s.w.bob.public());
    let commits = store.commits();
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, refused);
    app.flush_outbox_apart().await.unwrap();
    assert!(app.work_due().is_empty());
    assert_eq!(s.log(), before);
    assert_eq!(s.w.homeserver.identity_reads(&s.w.bob.public()), reads);
    assert_eq!(store.commits(), commits);
    // One queued behind them goes with the next flush, alone while it is refused as well.
    let next = app.queue(s.note("next")).await.unwrap();
    app.flush_outbox_apart().await.unwrap();
    assert_eq!(app.messages_to_send(), [next.clone()].into());
    app.flush_outbox().await.unwrap();
    assert_eq!(app.queued_messages("sample").await.unwrap().len(), 21);
    s.peer.lock().admitted = None;
    app.flush_outbox().await.unwrap();
    let mut received = vec![next];
    received.extend(refused);
    assert_eq!(s.peer.received(), received);
}

#[tokio::test]
async fn test_flush_outbox_tries_a_refused_resend_hourly_after_the_first_minutes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    s.peer.lock().admitted = Some(Default::default());
    let delivery = app.resend(&msg_id).await.unwrap();
    assert!(matches!(delivery, Delivery::Queued { .. }), "{delivery:?}");
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS - 1);
    assert!(flush_asks_bob(&s, &mut app).await);
    s.w.clock.advance_ms(1);
    assert!(!flush_asks_bob(&s, &mut app).await);
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(UNDELIVERABLE_RETRY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id], "{report:?}");
}

#[tokio::test]
async fn test_send_not_admitted_is_deleted_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    app.take_events();
    // Queued for 30 days from the first such answer, over tries spread across them
    // (Dispatch spec 11).
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        assert_eq!(
            app.flush_outbox().await.unwrap().queued,
            vec![msg_id.clone()]
        );
    }
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.undelivered, vec![msg_id.clone()]);
    assert!(report.queued.is_empty(), "{report:?}");
    // Deleted, plaintext and all, and the protocol told.
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    assert!(
        app.take_events().iter().any(|e| matches!(
            e,
            AppEvent::MessageUndelivered { msg_id: m, resend: false, .. } if *m == msg_id
        )),
        "the protocol is told"
    );
    // Durably: a load tells it again until it is acknowledged.
    let mut loaded = App::load(s.env(), s.protocol.clone(), World::config(), app.app_id())
        .await
        .unwrap();
    let told = loaded.take_events();
    assert!(
        told.iter().any(|e| matches!(
            e,
            AppEvent::MessageUndelivered { msg_id: m, .. } if *m == msg_id
        )),
        "{told:?}"
    );
    // Admitted later, it isn't sent.
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert!(report.done.is_empty(), "{report:?}");
    assert!(s.peer.received().is_empty());
}

/// A refusal with a code no version of the app knows is neither taken for final nor tried
/// for ever: the message stays queued as after `403 not_admitted`, then the protocol is told
/// that whether it arrived isn't known, since an envelope went out (Dispatch wire 7.6,
/// Dispatch spec 11).
#[tokio::test]
async fn test_send_unknown_code_is_queued_then_told_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let first = s.w.clock.now_ms();
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
    let Delivery::Queued {
        undeliverable_since_ms: Some(at),
        undeliverable_reason: Some(UndeliverableReason::UnknownCode),
        last_error: Some(text),
        ..
    } = delivery
    else {
        panic!("{delivery:?}");
    };
    assert_eq!(at, first);
    assert!(text.contains("teapot"), "{text}");
    app.take_events();
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        s.peer.fail_next_unknown("inbox", 403, "teapot");
        assert_eq!(
            app.flush_outbox().await.unwrap().queued,
            vec![msg_id.clone()]
        );
    }
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.unknown, vec![msg_id.clone()], "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    let events = app.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::DeliveryUnknown { msg_id: m, .. } if *m == msg_id
        )),
        "{events:?}"
    );
}

/// A code no rule names doesn't say that the recipient won't have the message, so every flush
/// goes on trying it.
#[tokio::test]
async fn test_flush_outbox_goes_on_trying_after_an_unknown_code() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.fail_next_unknown("inbox", 403, "teapot");
    app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(UNDELIVERABLE_QUICK_MS);
    for _ in 0..2 {
        s.peer.fail_next_unknown("inbox", 403, "teapot");
        assert!(flush_asks_bob(&s, &mut app).await);
    }
}

/// An unknown code whose status asks to try again later queues the message with no time
/// limit, and it goes once the service takes it.
#[tokio::test]
async fn test_send_unknown_code_to_try_again_later_goes_at_the_next_flush() {
    for status in [408, 425, 429, 503] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.peer.fail_next_unknown("inbox", status, "teapot");
        let (msg_id, delivery) = app.send(s.note("one")).await.unwrap();
        assert!(
            matches!(
                delivery,
                Delivery::Queued {
                    undeliverable_since_ms: None,
                    ..
                }
            ),
            "{status}: {delivery:?}"
        );
        assert_eq!(app.flush_outbox().await.unwrap().done, vec![msg_id.clone()]);
        assert_eq!(s.peer.received(), vec![msg_id]);
    }
}

#[tokio::test]
async fn test_send_not_admitted_is_tried_once_more_before_it_is_deleted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    for _ in 2..crate::app::UNDELIVERABLE_TRIES {
        s.w.clock
            .advance_ms(crate::app::UNDELIVERABLE_TRY_SPACING_MS);
        app.flush_outbox().await.unwrap();
    }
    // Admitted on day 29; the next flush comes past day 30, and the message goes.
    s.peer.lock().admitted = None;
    s.w.clock.advance_ms(9 * DAY_MS);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.done, vec![msg_id.clone()], "{report:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
}

#[tokio::test]
async fn test_send_not_admitted_is_deleted_at_45_days_with_sparse_flushes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    app.take_events();
    // Two flushes in 45 days: far fewer answers than confirm the 30 days.
    s.w.clock.advance_ms(20 * DAY_MS);
    app.flush_outbox().await.unwrap();
    s.w.clock
        .advance_ms(crate::app::UNDELIVERABLE_MAX_MS - 20 * DAY_MS - 1);
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
    // At 45 days from the first answer it goes, plaintext and all, untried.
    s.w.clock.advance_ms(1);
    s.peer.lock().admitted = None;
    let report = app.flush_outbox().await.unwrap();
    assert_eq!(report.undelivered, vec![msg_id.clone()], "{report:?}");
    assert_eq!(app.delivery(&msg_id).await.unwrap(), None);
    assert!(s.peer.received().is_empty());
    assert!(app.take_events().iter().any(|e| matches!(
        e,
        AppEvent::MessageUndelivered { id: _, msg_id: m, resend: false } if *m == msg_id
    )));
}

#[tokio::test]
async fn test_send_not_admitted_isnt_deleted_by_a_31_day_clock_jump() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    s.w.clock.advance_ms(31 * DAY_MS);
    for _ in 0..5 {
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
        s.w.clock.advance_ms(60_000);
    }
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_send_not_admitted_isnt_deleted_by_a_clock_jump() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.peer.lock().admitted = Some(Default::default());
    let (msg_id, _) = app.send(s.note("one")).await.unwrap();
    // The clock jumps 40 days ahead: one try counts, and the tries right after add none.
    s.w.clock.advance_ms(40 * DAY_MS);
    for _ in 0..5 {
        let report = app.flush_outbox().await.unwrap();
        assert_eq!(report.queued, vec![msg_id.clone()], "{report:?}");
        s.w.clock.advance_ms(60_000);
    }
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
}

#[tokio::test]
async fn test_send_with_an_invite_code_is_admitted() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let code = pubky_dispatch_core::enc::b64(&[4; 16]);
    s.peer.lock().admitted = Some(Default::default());
    s.peer.lock().codes.insert(code.clone(), 1);
    let mut message = s.note("hello");
    message.invite_code = Some(code);
    let (msg_id, delivery) = app.send(message).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
    // An invite code that isn't one is refused before anything is kept.
    let mut bad = s.note("x");
    bad.invite_code = Some("short".into());
    assert!(app.send(bad).await.is_err());
}

#[tokio::test]
async fn test_send_resend_seals_the_same_plaintext_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    s.peer.rotate(0).unwrap();
    let delivery = app.resend(&msg_id).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id.clone(), msg_id.clone()]);
    {
        let inner = s.peer.lock();
        let bob = inner.identity.public();
        let open = |envelope: &[u8]| {
            inner.apps[0]
                .receive_keys
                .iter()
                .find_map(|(key, _)| MessagePlaintext::open(envelope, &bob, &key.secret()).ok())
                .unwrap()
        };
        let first = open(&inner.inbox[0].envelope);
        let again = open(&inner.inbox[1].envelope);
        assert_eq!(first, again);
        assert_ne!(inner.inbox[0].envelope, inner.inbox[1].envelope);
    }
    let sent = app.sent_to(&s.w.bob.public(), 0, u64::MAX).await.unwrap();
    assert_eq!(sent.len(), 1);
}

/// Queued again, a sent message is tried by the next flush alone, once however often it was
/// queued.
#[tokio::test]
async fn test_queue_again_leaves_the_resend_to_a_flush() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    for _ in 0..2 {
        app.queue_again(&msg_id).await.unwrap();
    }
    assert_eq!(s.peer.received(), vec![msg_id.clone()]);
    app.flush_outbox().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.received(), vec![msg_id.clone(), msg_id]);
}

#[tokio::test]
async fn test_queue_again_of_an_unknown_message_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.queue_again("no-such-message").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_send_sent_message_shows_every_acceptance_time() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    let Delivery::Accepted {
        accepted_at_ms: first,
    } = delivery
    else {
        panic!("{delivery:?}");
    };
    s.w.clock.advance_ms(1000);
    s.peer.rotate(0).unwrap();
    app.resend(&msg_id).await.unwrap();
    s.w.clock.advance_ms(1000);
    app.resend(&msg_id).await.unwrap();
    let times = |sent: &[crate::app::SentMessage]| {
        sent.iter()
            .map(crate::app::SentMessage::accepted_times_ms)
            .collect::<Vec<_>>()
    };
    let all = app.sent_to(&s.w.bob.public(), 0, u64::MAX).await.unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].accepted_at_ms, first);
    assert_eq!(all[0].resent_at_ms.len(), 2);
    let every = all[0].accepted_times_ms();
    assert_eq!(every.len(), 3);
    assert_eq!(every[0], first);
    assert!(every.windows(2).all(|w| w[0] < w[1]), "{every:?}");
    // A window around a re-send's acceptance alone selects it too, with all its times
    // (Dispatch spec 11).
    let resent = every[2];
    let selected = app
        .sent_to(&s.w.bob.public(), resent, resent)
        .await
        .unwrap();
    assert_eq!(times(&selected), vec![every.clone()]);
    // A time no acceptance has selects nothing.
    let none = app
        .sent_to(&s.w.bob.public(), first + 1, every[1] - 1)
        .await
        .unwrap();
    assert!(none.is_empty());
}

#[tokio::test]
async fn test_send_resend_of_an_unknown_message_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.resend("no-such-message").await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_send_sent_messages_go_after_30_days() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let (msg_id, _) = app.send(s.note("hello")).await.unwrap();
    s.w.clock.advance_ms(29 * DAY_MS);
    app.flush_outbox().await.unwrap();
    assert!(app.delivery(&msg_id).await.unwrap().is_some());
    s.w.clock.advance_ms(2 * DAY_MS);
    app.flush_outbox().await.unwrap();
    assert!(app.delivery(&msg_id).await.unwrap().is_none());
    assert!(app.resend(&msg_id).await.is_err());
}

/// One run of the sending scenario: join, then one message to bob. Returns the report of its
/// last flush, or at the first error, as a process that died.
async fn send_scenario(
    s: &Setup,
    store: Arc<dyn StateStore>,
    approval: &mut Option<JoinRequest>,
    queued: &mut Option<String>,
) -> Result<crate::app::OutboxReport, AppError> {
    let keys = app_keys("wallet");
    let env = s.env_on(Arc::clone(&store));
    let mut app = match App::load(
        env.clone(),
        s.protocol.clone(),
        World::config(),
        keys.app_id_bytes(),
    )
    .await
    {
        Ok(app) => app,
        Err(AppError::Refused(Refusal::NotJoined)) => {
            let request = approval
                .get_or_insert_with(|| s.approve(&keys, &ALL_PERMISSIONS))
                .clone();
            App::join(env, s.protocol.clone(), World::config(), request).await?
        }
        Err(error) => return Err(error),
    };
    app.receive_known(None).await?;
    // A message queued before a crash whose answer the host didn't get is in the outbox.
    let mut report = app.flush_outbox().await?;
    if queued.is_none() {
        *queued = report.done.first().or(report.queued.first()).cloned();
    }
    if queued.is_none() {
        let msg_id = app.queue(s.note("hello")).await?;
        *queued = Some(msg_id);
        report = app.flush_outbox().await?;
    }
    Ok(report)
}

#[tokio::test]
async fn test_send_crash_at_each_commit_point_never_sends_twice() {
    let commits = {
        let s = Setup::new();
        let counting = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        send_scenario(
            &s,
            Arc::clone(&counting) as Arc<dyn StateStore>,
            &mut None,
            &mut None,
        )
        .await
        .unwrap();
        counting.commits()
    };
    assert!(commits > 6, "the scenario commits {commits} times");
    for stop_after in [false, true] {
        for n in 1..=commits {
            let s = Setup::new();
            let inner = Arc::new(MemoryStore::new());
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&inner) as Arc<dyn StateStore>,
                if stop_after {
                    StoreFault::StopAfter(n)
                } else {
                    StoreFault::StopBefore(n)
                },
            ));
            let mut approval = None;
            let mut queued = None;
            let first = send_scenario(
                &s,
                Arc::clone(&fault) as Arc<dyn StateStore>,
                &mut approval,
                &mut queued,
            )
            .await;
            assert!(fault.stopped(), "commit {n} of {commits} is reached");
            assert!(first.is_err());
            let report = send_scenario(
                &s,
                Arc::clone(&inner) as Arc<dyn StateStore>,
                &mut approval,
                &mut queued,
            )
            .await
            .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
            assert!(report.queued.is_empty(), "commit {n} ({stop_after})");
            let received = s.peer.received();
            assert_eq!(received.len(), 1, "commit {n} ({stop_after}): {received:?}");
            assert_eq!(Some(&received[0]), queued.as_ref());
            assert_eq!(
                s.reply_grants(&s.w.bob.public()),
                1,
                "commit {n} ({stop_after})"
            );
            let app = App::load(
                s.env_on(Arc::clone(&inner) as Arc<dyn StateStore>),
                s.protocol.clone(),
                World::config(),
                app_keys("wallet").app_id_bytes(),
            )
            .await
            .unwrap();
            assert!(accepted(
                &app.delivery(&received[0]).await.unwrap().unwrap()
            ));
            assert!(app.outbox_record(&received[0]).await.is_none());
        }
    }
}

#[tokio::test]
async fn test_send_own_identity_goes_to_recent_peers_after_a_removal() {
    let s = Setup::new();
    let phone = s.join("phone").await.app_id();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].signed(),
        app.own_identity().signed()
    );
    let doc = remove_app(&s, phone);
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        crate::app::IdentityRefresh::Newer { .. }
    ));
    app.flush_outbox().await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].signed(),
        doc.signed()
    );
    // A version that removes nothing more goes to nobody.
    s.peer.lock().requests.clear();
    s.w.next_doc(|_| {});
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
}

#[tokio::test]
async fn test_pause_before_the_own_identity_goes_to_recent_peers() {
    // The delivery owed is all the loaded app has to send: it meets the pause as any write
    // does, and the delivery stays owed.
    let s = Setup::new();
    let phone = s.join("phone").await.app_id();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    app.receive(None).await.unwrap();
    let me = app.app_id();
    remove_app(&s, phone);
    other_copy_registers(&s.w.dispatch, &app.cert().clone(), 1);
    drop(app);
    let mut app = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    app.refresh_identity().await.unwrap();
    s.peer.lock().requests.clear();
    assert_eq!(
        *app.flush_outbox().await.unwrap_err().unkept(),
        AppError::Refused(Refusal::Paused)
    );
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
    assert!(app.owes_identity(&s.w.bob.public()).await.unwrap());
}

#[tokio::test]
async fn test_send_held_messages_stay_queued_while_a_removal_reaches_the_held_peer() {
    // A hold covers message tries only: the identity after a removal still reaches the held
    // peer, and the held message waits until the user releases or withdraws it (Dispatch spec
    // 11 "Held or withdrawn by the app", 12.2 step 5).
    for release in [true, false] {
        let s = Setup::new();
        let phone = s.join("phone").await.app_id();
        let mut app = s.join("wallet").await;
        let (sent, _) = app.send(s.note("hello")).await.unwrap();
        let pending = app.queue(s.note("later")).await.unwrap();
        let peer = s.w.bob.public();
        app.hold_queued(&peer).await.unwrap();
        let doc = remove_app(&s, phone);
        assert!(matches!(
            app.refresh_identity().await.unwrap(),
            crate::app::IdentityRefresh::Newer { .. }
        ));
        app.flush_outbox().await.unwrap();
        assert_eq!(
            s.peer.lock().peers[&s.w.alice.public()].signed(),
            doc.signed()
        );
        assert_eq!(s.peer.received(), std::slice::from_ref(&sent));
        let queued = app.queued_messages("sample").await.unwrap();
        assert_eq!(queued.len(), 1);
        assert_eq!(queued[0].msg_id, pending);
        assert!(queued[0].counterparty_held);
        app.take_events();
        if release {
            app.release_queued(&peer).await.unwrap();
            app.flush_outbox().await.unwrap();
            app.flush_outbox().await.unwrap();
            assert_eq!(s.peer.received(), [sent, pending], "delivered once");
        } else {
            assert_eq!(
                app.withdraw_queued(&peer).await.unwrap(),
                std::slice::from_ref(&pending)
            );
            assert!(app.take_events().iter().any(|event| matches!(
                event,
                AppEvent::MessageUndelivered { msg_id, .. } if *msg_id == pending
            )));
            app.release_queued(&peer).await.unwrap();
            app.flush_outbox().await.unwrap();
            assert_eq!(s.peer.received(), [sent], "never delivered");
        }
        assert!(app.queued_messages("sample").await.unwrap().is_empty());
    }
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

#[tokio::test]
async fn test_send_no_delivery_to_a_peer_written_to_long_ago() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let before = s.peer.lock().peers[&s.w.alice.public()].version();
    s.w.clock.advance_ms(31 * DAY_MS);
    s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    assert_eq!(s.peer.lock().peers[&s.w.alice.public()].version(), before);
}

// -------------------------------------------------------------------------------------
// Admission

#[tokio::test]
async fn test_admission_invite_code_registers_shows_and_withdraws() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let expires = START + HOUR;
    let code = app.register_invite_code(expires, 1).await.unwrap();
    assert_eq!(invite_code_hash(&code.code).unwrap(), code.code_hash);
    assert_eq!(
        code.uri(&s.w.alice.public()),
        format!(
            "pubky://{}?dispatch=invite&code={}",
            pubky_dispatch_core::enc::pubky_id(&s.w.alice.public()),
            code.code
        )
    );
    assert!(s.w.dispatch.applied().iter().any(
        |op| matches!(&op.body().kind, OpKind::InviteCodePut(put) if put.code_hash == code.code_hash)
    ));
    assert_eq!(app.invite_codes().await.unwrap(), vec![code.clone()]);
    let list = app.allow_list().await.unwrap();
    assert_eq!(list.invite_codes.len(), 1);
    app.withdraw_invite_code(&code.code_hash).await.unwrap();
    assert!(app.invite_codes().await.unwrap().is_empty());
    // Withdrawn already: the Dispatch has none.
    let error = app.withdraw_invite_code(&code.code_hash).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
}

#[tokio::test]
async fn test_admission_invite_code_refusals() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let error = app.register_invite_code(START + HOUR, 0).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    let mut plain = s.join_with("phone", &[]).await;
    let error = plain
        .register_invite_code(START + HOUR, 1)
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
}

#[tokio::test]
async fn test_admission_connect_request_allowed_becomes_an_invite() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let carol = [21; 32];
    let dave = [22; 32];
    s.w.dispatch.push_connect(carol);
    s.w.dispatch.push_connect(dave);
    let list = app.connect_requests().await.unwrap();
    assert_eq!(list.requests.len(), 2);
    app.allow_connect(&carol).await.unwrap();
    assert_eq!(s.w.dispatch.connects(), vec![dave]);
    assert_eq!(s.reply_grants(&carol), 1);
    assert!(app.admits(&carol).await.unwrap());
    app.decline_connect(&dave).await.unwrap();
    assert!(s.w.dispatch.connects().is_empty());
    assert!(!app.admits(&dave).await.unwrap());
    let error = app.decline_connect(&dave).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotFound));
}

#[tokio::test]
async fn test_admission_ask_to_connect_delivers_the_identity_first() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    assert!(app.ask_to_connect(&s.w.bob.public()).await.unwrap());
    assert_eq!(s.peer.lock().connects, vec![s.w.alice.public()]);
    assert_eq!(
        s.peer.routes(),
        vec!["POST connect", "PUT peers", "POST connect"]
    );
    // Where connect requests are off: refused.
    s.peer
        .fail_next("connect", ErrorCode::NotAdmitted, json!({}));
    let error = app.ask_to_connect(&s.w.bob.public()).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::NotAdmitted));
}

#[tokio::test]
async fn test_admission_kept_peers_and_deny_list() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let carol = [21; 32];
    let dave = [22; 32];
    app.keep_peer(&carol).await.unwrap();
    app.deny(&dave).await.unwrap();
    let list = app.allow_list().await.unwrap();
    assert_eq!(list.kept_peers().collect::<Vec<_>>(), vec![carol]);
    assert_eq!(list.deny, vec![dave]);
    assert!(app.admits(&carol).await.unwrap());
    app.remove_kept_peer(&carol).await.unwrap();
    app.undeny(&dave).await.unwrap();
    let list = app.allow_list().await.unwrap();
    assert!(list.kept_peers().next().is_none() && list.deny.is_empty());
    assert!(!app.admits(&carol).await.unwrap());
    // Without lists.manage: refused before anything is sent.
    let mut plain = s.join_with("phone", &[Permission::ReplyAdd]).await;
    let error = plain.keep_peer(&carol).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    let error = plain.allow_list().await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

#[tokio::test]
async fn test_admission_either_reason_keeps_the_peer_across_a_signed_read() {
    use pubky_dispatch_core::admission::ReplyOrigin;

    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let peer = [21; 32];
    for remove_kept_first in [true, false] {
        app.invite(&peer).await.unwrap();
        app.keep_peer(&peer).await.unwrap();
        let listed = app.allow_list().await.unwrap();
        let [both] = listed.peers.as_slice() else {
            panic!("{listed:?}")
        };
        assert_eq!(both.pubky, peer);
        assert!(both.kept);
        assert_eq!(both.reply.unwrap().origin, ReplyOrigin::App(app.app_id()));
        if remove_kept_first {
            app.remove_kept_peer(&peer).await.unwrap();
        } else {
            app.remove_reply(&peer).await.unwrap();
        }
        let listed = app.allow_list().await.unwrap();
        let [remaining] = listed.peers.as_slice() else {
            panic!("{listed:?}")
        };
        assert_eq!(remaining.pubky, peer);
        assert_eq!(remaining.kept, !remove_kept_first);
        assert_eq!(
            remaining.reply,
            if remove_kept_first { both.reply } else { None }
        );
        assert!(app.admits(&peer).await.unwrap());
        if remove_kept_first {
            app.remove_reply(&peer).await.unwrap();
        } else {
            app.remove_kept_peer(&peer).await.unwrap();
        }
        assert!(app.allow_list().await.unwrap().peers.is_empty());
        assert!(!app.admits(&peer).await.unwrap());
    }
}

#[tokio::test]
async fn test_admission_list_changes_in_the_feed_are_followed() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let carol = [21; 32];
    wallet.invite(&carol).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.admits(&carol).await.unwrap());
    wallet.remove_reply(&carol).await.unwrap();
    phone.receive(None).await.unwrap();
    assert!(!phone.admits(&carol).await.unwrap());
}

// -------------------------------------------------------------------------------------
// Shared records

#[tokio::test]
async fn test_record_conflict_batch_takes_the_competing_write_and_can_build_on_it() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    let won = phone
        .put_record(&target, &value(&["second"]), vec![])
        .await
        .unwrap();

    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let held = wallet.shared_record(&won.key).await.unwrap().unwrap();
    assert!(held.authenticated);
    assert_eq!((held.version, held.writer), (won.version, won.writer));
    assert_eq!(held.content, won.content);
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(held));
    let built = wallet
        .put_record(&target, &value(&["second", "third"]), vec![])
        .await
        .unwrap();
    assert!(built.version > won.version);
}

#[tokio::test]
async fn test_record_conflict_condition_judges_the_guarded_key() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let guard = s.target("guard");
    let output = s.target("output");
    let output_key = wallet.record_key(&output).unwrap();
    let first = phone
        .put_record(&guard, &value(&["first"]), vec![])
        .await
        .unwrap();
    let view = wallet.client.record(&first.key).await.unwrap().view;
    let condition = Condition::RecordCurrent {
        key: first.key,
        revision: view.revision,
        deleted: false,
    };
    let entry = wallet
        .record_op(&output, Some(&value(&["output"])), vec![condition])
        .await
        .unwrap();
    let next = phone
        .put_record(&guard, &value(&["first", "second"]), vec![])
        .await
        .unwrap();
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(wallet.shared_record(&output_key).await.unwrap(), None);
    assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(next));
}

#[tokio::test]
async fn test_record_conflict_position_and_read_scope_preserve_held_content() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let target = s.target("guard");
    let first = phone
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    let held = wallet.read_record(&target).await.unwrap().unwrap();
    let newer = phone
        .put_record(&target, &value(&["first", "second"]), vec![])
        .await
        .unwrap();
    let batch = OpBatch::new().op_if(
        OpKind::DenyPut { pubky: [9; 32] },
        vec![Condition::RecordVersion {
            key: first.key,
            version: first.version,
        }],
    );
    let current = |error: AppError| match error {
        AppError::Dispatch(crate::error::ClientError::Dispatch {
            code: ErrorCode::Conflict,
            current,
            ..
        }) => current,
        other => panic!("expected a write conflict, got {other:?}"),
    };
    let shown = current(wallet.submit_batch(batch.clone()).await.unwrap_err());
    assert_eq!(shown["record_version"]["version"], newer.version.version);
    assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(held));
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(newer));
    assert_eq!(
        current(limited.submit_batch(batch).await.unwrap_err()),
        json!({})
    );
    assert_eq!(limited.shared_record(&first.key).await.unwrap(), None);
}

#[tokio::test]
async fn test_record_conflict_stored_retry_takes_the_competing_write() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    let id = error.kept_batch().unwrap();
    let winner = phone
        .put_record(&target, &value(&["second"]), vec![])
        .await
        .unwrap();

    let mut wallet = App::load(
        s.env(),
        s.protocol.clone(),
        World::config(),
        wallet.app_id(),
    )
    .await
    .unwrap();
    wallet.resume_batches().await.unwrap();
    assert_eq!(
        wallet.shared_record(&winner.key).await.unwrap(),
        Some(winner)
    );
    assert!(
        matches!(wallet.kept_batch(id).await.unwrap(), Some(crate::app::KeptBatchStatus::Dropped {
        reason: crate::app::KeptBatchDrop::Refused {code}, ..
    }) if code == "conflict")
    );
}

#[tokio::test]
async fn test_record_conflict_overtaken_by_a_later_read_keeps_the_later_write() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let entry = wallet
        .record_op(&target, Some(&value(&["first"])), vec![])
        .await
        .unwrap();
    let batch = wallet.sign_ops(vec![entry], None).unwrap();
    phone
        .put_record(&target, &value(&["second"]), vec![])
        .await
        .unwrap();
    let service_key = wallet.client.pinned_key().unwrap();
    let failure = wallet
        .client
        .submit_proved_by(&batch, &service_key)
        .await
        .unwrap_err();
    let crate::error::ClientError::Dispatch {
        code: ErrorCode::Conflict,
        current,
        ..
    } = failure.error
    else {
        panic!("expected a competing write")
    };
    let later = phone
        .put_record(&target, &value(&["second", "third"]), vec![])
        .await
        .unwrap();
    assert_eq!(
        wallet.read_record(&target).await.unwrap(),
        Some(later.clone())
    );
    wallet
        .note_record_conflict(&batch, &current, failure.head.as_deref())
        .await
        .unwrap();
    assert_eq!(wallet.shared_record(&later.key).await.unwrap(), Some(later));
}

#[tokio::test]
async fn test_record_conflict_absence_after_a_forgotten_delete_allows_a_new_create() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let key = created_and_deleted(&mut wallet, &target).await;
    let entry = wallet
        .record_op(&target, Some(&value(&["new"])), vec![])
        .await
        .unwrap();
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
    let error = wallet
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap_err();
    let AppError::Dispatch(crate::error::ClientError::Dispatch {
        code: ErrorCode::Conflict,
        current,
        ..
    }) = error
    else {
        panic!("expected a forgotten delete")
    };
    assert_eq!(
        current,
        json!({"record": {"key": pubky_dispatch_core::enc::b64(&key), "generation": 0, "version": 0}, "record_view": null})
    );
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    let created = wallet
        .put_record(&target, &value(&["new"]), vec![])
        .await
        .unwrap();
    assert!(created.authenticated);
    assert_eq!(wallet.read_record(&target).await.unwrap(), Some(created));
}

#[tokio::test]
async fn test_records_put_conflict_reads_again_and_recomputes() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    // The phone holds nothing yet: its create conflicts, then it builds on what it reads.
    let mut calls = 0;
    let written = phone
        .update_record(&target, vec![], |current| {
            calls += 1;
            let mut all = ids(current);
            all.push("b".into());
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            Some(value(&all))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(calls, 2);
    assert_eq!(ids(written.content.value()), vec!["a", "b"]);
    let read = wallet.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), vec!["a", "b"]);
    assert!(read.authenticated);
    // The wallet's stale write now conflicts, and it reads the newer one again.
    let key = wallet.record_key(&target).unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    let error = wallet
        .put_record(
            &target,
            &value(&["x"]),
            vec![Condition::RecordVersion {
                key,
                version: pubky_dispatch_core::ops::RecordVersion::new(1, 1),
            }],
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(wallet.shared_record(&key).await.unwrap().unwrap(), held);
}

#[tokio::test]
async fn test_records_delete_then_create_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let deleted = app.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(deleted.content, RecordContent::Deleted);
    let again = app
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(again.content.value()), vec!["c"]);
    assert!(again.version > deleted.version);
}

#[tokio::test]
async fn test_records_value_that_isnt_json_is_refused_before_it_is_sent() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    let written = s.w.dispatch.applied().len();
    for bad in [
        &b"not json"[..],
        b"",
        b"{\"a\":1} trailing",
        b"\xEF\xBB\xBF{}",
    ] {
        let error = app.put_record(&target, bad, vec![]).await.unwrap_err();
        assert!(
            matches!(error, AppError::Refused(Refusal::Usage(_))),
            "{error:?}"
        );
        assert!(app.record_op(&target, Some(bad), vec![]).await.is_err());
    }
    // Refused before the protocol marks it: the mark queued for the next write is still
    // there.
    s.protocol.pads.lock().unwrap().push_back(0);
    assert!(
        app.record_op(&target, Some(b"not json"), vec![])
            .await
            .is_err()
    );
    assert_eq!(s.protocol.pads.lock().unwrap().len(), 1);
    s.protocol.pads.lock().unwrap().clear();
    // Nothing was signed, kept or sent.
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        app.shared_record(&app.record_key(&target).unwrap())
            .await
            .unwrap()
            .is_none()
    );
    // A JSON value goes as before.
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
}

#[tokio::test]
async fn test_records_stale_epoch_takes_the_new_keys_and_writes_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let cert = app.cert().clone();
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    s.w.next_doc(|body| body.data_epoch = 2);
    for part in seal_bundle_parts(&s.w.alice, &cert, 1, 2, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: app.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    let target = s.target("n1");
    let written = app
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(app.data_epoch(), 2);
    let key = app.record_key(&target).unwrap();
    let held = s.w.dispatch.record(&key).unwrap();
    let OpKind::RecordPut(put) = SignedOp::peek(&held.op).unwrap().body().kind.clone() else {
        panic!("a record.put")
    };
    assert_eq!(put.value_sealed.data_epoch, 2);
    assert_eq!(ids(written.content.value()), vec!["a"]);
}

#[tokio::test]
async fn test_records_without_the_current_key_writes_nothing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.next_doc(|body| body.data_epoch = 2);
    let target = s.target("n1");
    let error = app
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert!(
        s.w.dispatch
            .record(&app.record_key(&target).unwrap())
            .is_none()
    );
}

#[tokio::test]
async fn test_records_mark_as_large_as_a_record_is_kept() {
    // A protocol's mark may hold the whole record, up to the value limit (Dispatch wire 9.2).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let target = s.target("n1");
    *s.protocol.pad.lock().unwrap() = 255 * 1024;
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = app.record_key(&target).unwrap();
    let mark = app.record_seen(&key).await.unwrap().unwrap();
    assert!(mark.len() > 255 * 1024, "{}", mark.len());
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

#[tokio::test]
async fn test_records_unmarkable_write_from_another_app_keeps_the_mark_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The wallet's next write is one the phone's mark of can't be kept.
    wallet
        .put_record(&target, &value(&["a", "b", "c"]), vec![])
        .await
        .unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let report = phone.receive(None).await.unwrap();
    *s.protocol.pad.lock().unwrap() = 0;
    // The write is taken, the protocol is told, durably, and the mark held stays.
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), ["a", "b", "c"]);
    assert!(uncheckable(&report.events, &key), "{:?}", report.events);
    assert!(uncheckable(&phone.kept_duties().await.unwrap(), &key));
    let held = phone.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a", "b"]);
    // So a later write that drops what was seen before is still flagged.
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
}

#[tokio::test]
async fn test_records_own_write_whose_mark_wont_fit_is_refused() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = phone.record_key(&target).unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let error = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    assert!(s.w.dispatch.record(&key).is_none());
    // Within the bound, it is sent.
    *s.protocol.pad.lock().unwrap() = 0;
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(s.w.dispatch.record(&key).is_some());
}

#[tokio::test]
async fn test_records_own_write_unmarkable_once_taken_drops_the_mark_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The phone drops b itself. Its mark fits when the write is built, not once taken.
    s.protocol
        .pads
        .lock()
        .unwrap()
        .extend([0, MAX_SEEN_MARK_BYTES]);
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(s.protocol.pads.lock().unwrap().is_empty());
    assert!(uncheckable(
        &phone.unacknowledged_events().await.unwrap(),
        &key
    ));
    assert_eq!(phone.record_seen(&key).await.unwrap(), None);
    // The wallet builds on the phone's write, honestly: nothing it drops was seen after it.
    wallet.receive(None).await.unwrap();
    wallet
        .put_record(&target, &value(&["a", "c"]), vec![])
        .await
        .unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), ["a", "c"]);
}

/// The later-write check is told what the write builds on, and whether the app holds that
/// version: it does for the first write, a create over nothing held, and for a write read
/// in the feed after the one it holds, and doesn't for the current view of a record written
/// twice since.
#[tokio::test]
async fn test_records_regression_check_sees_the_write_base() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let version = |record: Option<crate::app::SharedRecord>| record.unwrap().version;
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let first = version(phone.shared_record(&key).await.unwrap());
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let second = version(phone.shared_record(&key).await.unwrap());
    assert_eq!(
        *s.protocol.bases.lock().unwrap(),
        vec![
            WriteBase {
                repair: None,
                expected_version: RecordVersion::NONE,
                held: true,
                conditions: Vec::new(),
                written_at_ms: Some(s.w.clock.now_ms()),
            },
            WriteBase {
                repair: None,
                expected_version: first,
                held: true,
                conditions: Vec::new(),
                written_at_ms: Some(s.w.clock.now_ms()),
            }
        ]
    );
    // Two writes later, the phone reads only the record's current view: it builds on the
    // write after the one the phone holds.
    wallet
        .put_record(&target, &value(&["a", "b", "c"]), vec![])
        .await
        .unwrap();
    let third = version(wallet.shared_record(&key).await.unwrap());
    wallet
        .put_record(&target, &value(&["a", "b", "c", "d"]), vec![])
        .await
        .unwrap();
    let fourth = version(phone.read_record(&target).await.unwrap());
    assert!(second < third && third < fourth);
    assert_eq!(
        s.protocol.bases.lock().unwrap().last(),
        Some(&WriteBase {
            repair: None,
            expected_version: third,
            held: false,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        })
    );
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

async fn record_after_two_losses(
    s: &Setup,
) -> (App, App, RecordTarget, crate::app::RecordApplication) {
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert!(held.authenticated && held.version == original.version);

    for lost in [1, 2] {
        lose_service(s, lost);
        for app in [&mut writer, &mut reader] {
            app.refresh_identity().await.unwrap();
            app.receive_known(None).await.unwrap();
        }
    }
    let current = writer
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    let received = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received.application, current.application);
    assert_eq!(current.application.generation, 3);
    assert_eq!(current.installed_version, RecordVersion::new(1, 1));
    assert!(current.installed_version < original.version);
    for record in [&current, &received] {
        assert!(record.record.authenticated);
        assert_eq!(record.record.version, original.version);
    }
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

#[tokio::test]
async fn test_recovery_write_base_normal_write_clears_upload_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let key = current.record.key;
    assert_eq!(
        stored_record(&writer, &key).await["upload_version"],
        current.installed_version.version
    );
    let written = writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    assert!(
        stored_record(&writer, &key)
            .await
            .get("upload_version")
            .is_none()
    );
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        written.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_above_authenticated_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    answer.view.version = current.record.version.version + 1;
    take_record_answer(&mut writer, &target, &answer).await;
    assert!(
        stored_record(&writer, &current.record.key)
            .await
            .get("upload_version")
            .is_none()
    );
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        current.record.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_between_bound_and_authenticated_version() {
    let s = Setup::new();
    let (mut writer, _, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    answer.view.version = current.installed_version.version + 1;
    assert!(answer.view.version < current.record.version.version);
    take_record_answer(&mut writer, &target, &answer).await;
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        current.record.version
    );

    writer
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
}

#[tokio::test]
async fn test_recovery_write_base_cooperative_move() {
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(original.authenticated && original.version.version > 1);
    move_frozen(&s);
    writer.refresh_identity().await.unwrap();
    writer.follow_provider().await.unwrap();
    assert_eq!(writer.state.meta.generation, 2);
    assert_eq!(writer.own_identity().body().recovery_from, None);

    let mut answer = writer.client.record(&original.key).await.unwrap();
    assert_eq!(answer.head.generation, 2);
    answer.view.version = 1;
    answer.view.revision.generation = answer.head.generation;
    answer.view.revision.seq = answer.head.seq;
    take_record_answer(&mut writer, &target, &answer).await;
    let mut stored = stored_record(&writer, &original.key).await;
    assert!(stored.get("upload_version").is_none());
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        original.version
    );

    // A saved upload version also needs evidence of a loss before signing.
    stored["upload_version"] = json!(answer.view.version);
    let mut tx = writer.tx().unwrap();
    tx.put(&crate::app::records::record_key_of(&original.key), &stored)
        .unwrap();
    writer.commit(tx).await.unwrap();
    assert_eq!(
        signed_record_base(&mut writer, &target).await,
        original.version
    );
}

#[tokio::test]
async fn test_recovery_write_base_future_application() {
    for future_head in [false, true] {
        let s = Setup::new();
        let (mut writer, _, target, current) = Box::pin(record_after_one_loss(&s)).await;
        let before = signed_record_base(&mut writer, &target).await;
        assert_eq!(
            stored_record(&writer, &current.record.key).await["upload_version"],
            before.version
        );
        let mut answer = writer.client.record(&current.record.key).await.unwrap();
        answer.view.version = 1;
        assert!(answer.view.version < before.version);
        answer.view.revision.generation = writer.own_identity().generation() + 1;
        answer.head.seq += 1;
        answer.view.revision.seq = answer.head.seq;
        if future_head {
            answer.head.generation = answer.view.revision.generation;
        }
        let read = read_record_answer(&mut writer, &target, &answer).await;
        assert_eq!(read, crate::app::records::WriteRead::Equal);
        assert!(
            stored_record(&writer, &current.record.key)
                .await
                .get("upload_version")
                .is_none()
        );
        assert_eq!(signed_record_base(&mut writer, &target).await, before);
    }
}

#[tokio::test]
async fn test_recovery_write_base_receipt_after_unproved_upload() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let original = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let view = writer.client.record(&original.key).await.unwrap().view;
    let lost_identity = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.receive(None).await.unwrap();
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost_identity),
        records: vec![UploadedOp {
            op: view.op,
            cert: view.cert,
            proof: None,
        }],
        ..RecoveryUpload::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let first = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert!(!first.record.authenticated);
    assert_eq!(first.installed_version, RecordVersion::new(1, 1));
    assert!(first.installed_version < original.version);

    upload.records.clear();
    upload.proofs.push(view.proof.unwrap());
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let dated = reader
        .read_record_application(&target)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(dated.installed_version, original.version);
    assert!(!dated.record.authenticated);
    reader
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
}

#[tokio::test]
async fn test_recovery_scoped_receipt_withdraws_the_held_copy_and_dates_replays() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    for current in [true, false] {
        let s = Setup::new();
        let target = split_role_target(&s);
        let mut writer = join_scoped(
            &s,
            "creator",
            &["sample-a", "sample-create", "sample-update"],
        )
        .await;
        let mut reader = s.join("phone").await;
        let key = writer
            .put_record(&target, &value(&["first"]), vec![])
            .await
            .unwrap()
            .key;
        let first = writer.client.record(&key).await.unwrap().view;
        writer
            .put_record(&target, &value(&["first", "second"]), vec![])
            .await
            .unwrap();
        let second = writer.client.record(&key).await.unwrap().view;
        let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
        s.w.clock.advance_ms(HOUR);
        let later = renewal_of(
            &s,
            "creator",
            &["sample-a", "sample-create", "sample-update"],
        );
        lose_service(&s, 1);
        reader.refresh_identity().await.unwrap();
        reader.receive(None).await.unwrap();

        let candidate = UploadedOp {
            op: first.op,
            cert: later.signed().clone(),
            proof: None,
        };
        let other = UploadedOp {
            op: second.op.clone(),
            cert: second.cert,
            proof: None,
        };
        let mut upload = RecoveryUpload {
            lost_identity: Some(lost),
            records: if current {
                vec![candidate.clone(), other]
            } else {
                vec![other, candidate.clone()]
            },
            ..RecoveryUpload::default()
        };
        reader.client.recovery_upload(&upload, false).await.unwrap();
        assert!(reader.client.record(&key).await.unwrap().view.divergent);
        upload.records.clear();
        upload.proofs.push(first.proof.unwrap());
        let changes = reader
            .client
            .recovery_upload(&upload, false)
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(changes.unverified, 1);
        assert_eq!(changes.records, [key]);
        let held = reader.client.record(&key).await.unwrap().view;
        assert_eq!(held.op, second.op);
        assert!(!held.divergent);

        upload.proofs.clear();
        upload.records.push(candidate);
        let changes = reader
            .client
            .recovery_upload(&upload, false)
            .await
            .unwrap()
            .result
            .unwrap();
        assert_eq!(changes.unverified, 1);
        assert!(!reader.client.record(&key).await.unwrap().view.divergent);
    }
}

#[tokio::test]
async fn test_scripted_qualifying_child_bypasses_corrupt_parent() {
    Box::pin(scripted_corrupt_parent(true)).await;
}

#[tokio::test]
async fn test_scripted_corrupt_parent_refuses_only_its_item() {
    Box::pin(scripted_corrupt_parent(false)).await;
}

async fn scripted_corrupt_parent(prove_child: bool) {
    use crate::client::answers::{RecoveryUpload, UploadedOp};
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("shared");
    let key = writer
        .put_record(&target, &value(&["one"]), vec![])
        .await
        .unwrap()
        .key;
    let original = writer.client.record(&key).await.unwrap().view;
    let op = writer
        .record_op(&target, Some(&value(&["one", "competing"])), vec![])
        .await
        .unwrap();
    let competing = writer.sign_ops(vec![op], None).unwrap();
    writer
        .put_record(&target, &value(&["one", "two"]), vec![])
        .await
        .unwrap();
    let child = writer.client.record(&key).await.unwrap().view;
    let other_key = writer
        .put_record(&s.target("other"), &value(&["three"]), vec![])
        .await
        .unwrap()
        .key;
    let other = writer.client.record(&other_key).await.unwrap().view;
    let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    let mut repeat = UploadedOp {
        op: child.op.clone(),
        cert: child.cert,
        proof: None,
    };
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost),
        records: vec![
            UploadedOp {
                op: original.op,
                cert: original.cert,
                proof: original.proof,
            },
            repeat.clone(),
        ],
        ..RecoveryUpload::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        let parent = held.parent_copy.as_mut().unwrap();
        if prove_child {
            parent.cert.sig.clear();
        } else {
            held.proved_parent = Some([89; 32]);
        }
    }
    if prove_child {
        repeat.proof = child.proof;
    } else {
        repeat.op = competing.ops()[0].signed().clone();
    }
    upload.records = vec![
        repeat,
        UploadedOp {
            op: other.op.clone(),
            cert: other.cert,
            proof: None,
        },
    ];
    let changes = reader
        .client
        .recovery_upload(&upload, false)
        .await
        .unwrap()
        .result
        .unwrap();
    assert_eq!(changes.unverified, u64::from(!prove_child));
    assert_eq!(
        reader.client.record(&other_key).await.unwrap().view.op,
        other.op
    );
    let held = s.w.dispatch.record(&key).unwrap();
    assert_eq!(held.op, child.op);
    assert!(changes.divergent.is_empty());
    assert_eq!(held.uploaded, Some(prove_child));
    assert!(held.parent_copy.is_none());
}

#[tokio::test]
async fn test_recovery_write_base_unseen_upload() {
    for delete in [false, true] {
        let s = Setup::new();
        let (mut writer, mut reader, target, current) = Box::pin(record_after_one_loss(&s)).await;
        if delete {
            s.protocol
                .observe_deletes
                .store(true, std::sync::atomic::Ordering::SeqCst);
            writer.delete_record(&target, vec![]).await.unwrap();
        } else {
            writer
                .put_record(&target, &value(&["a", "b"]), vec![])
                .await
                .unwrap();
        }
        s.protocol.bases.lock().unwrap().clear();
        reader.refresh_identity().await.unwrap();
        reader.receive(None).await.unwrap();
        let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
        assert_eq!(base.expected_version, current.installed_version);
        assert_eq!(
            base.conditions,
            [Condition::RecordCurrent {
                key: current.record.key,
                revision: current.application,
                deleted: false,
            }]
        );
        assert!(base.held);
        if delete {
            let receipts = deletion_receipts(&reader).await;
            assert_eq!(receipts.len(), 1);
            assert_eq!(
                receipts[0]["value"].as_str().unwrap().as_bytes(),
                value(&["a"])
            );
            assert_eq!(receipts[0]["dated"], true);
        }
    }
}

#[tokio::test]
async fn test_recovery_write_base_unseen_upload_different_hash() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_one_loss(&s)).await;
    writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let mut answer = writer.client.record(&current.record.key).await.unwrap();
    let mut body = SignedOp::peek(&answer.view.op).unwrap().body().clone();
    let [Condition::RecordCurrent { revision, .. }] = &mut body.conditions[..] else {
        panic!("expected the upload application");
    };
    revision.item_hash[0] ^= 1;
    let op = SignedOp::sign(&app_keys("writer"), body).unwrap();
    answer.view.op = op.signed().clone();
    answer.view.revision.item_hash = op.item_hash().unwrap();
    answer.view.proof = None;

    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    assert_eq!(
        read_record_answer(&mut reader, &target, &answer).await,
        crate::app::records::WriteRead::Taken
    );
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(!base.held);
}

#[tokio::test]
async fn test_recovery_write_base_received_put() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    s.protocol.bases.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(base.held);
}

#[tokio::test]
async fn test_recovery_write_base_received_delete() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    reader.receive(None).await.unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(base.held);
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0]["value"].as_str().unwrap().as_bytes(),
        value(&["a"])
    );
    assert_eq!(receipts[0]["dated"], false);
}

#[tokio::test]
async fn test_recovery_write_base_delete_names_another_application() {
    let s = Setup::new();
    let (mut writer, mut reader, target, current) = Box::pin(record_after_two_losses(&s)).await;
    let mut answer = reader.client.record(&current.record.key).await.unwrap();
    answer.view.revision.seq += 1;
    take_record_answer(&mut reader, &target, &answer).await;
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    s.protocol.bases.lock().unwrap().clear();
    reader.read_record(&target).await.unwrap().unwrap();
    let base = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(base.expected_version, current.installed_version);
    assert!(!base.held);
    reader.receive(None).await.unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
}

/// A write over a record the app holds deleted names the delete, and builds on what it
/// holds.
#[tokio::test]
async fn test_records_regression_base_of_a_write_over_a_held_delete_is_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let deleted = wallet.delete_record(&target, vec![]).await.unwrap().version;
    phone.receive(None).await.unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last,
        WriteBase {
            repair: None,
            expected_version: deleted,
            held: true,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }
    );
}

/// A write built on one the app refused and only follows doesn't build on what it holds.
#[tokio::test]
async fn test_records_regression_base_of_a_write_on_a_flagged_one_isnt_held() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The wallet drops b, which the phone flags and follows; then writes on it.
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().unwrap().flagged);
    let flagged = version_of(&wallet, &key).await;
    wallet
        .put_record(&target, &value(&["a", "b", "c"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(
        last,
        WriteBase {
            repair: None,
            expected_version: flagged,
            held: false,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }
    );
}

/// The later-write check is told the conditions the write's operation signed, in order, so
/// a protocol's reader rule can require one, such as a `claim_step` on the claim of what the
/// write drops (Dispatch spec 8.2).
#[tokio::test]
async fn test_records_regression_check_sees_the_write_conditions() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let now = s.w.clock.now_ms();
    let conditions = vec![
        Condition::ClaimStep {
            claim_key: [9; 32],
            step: 0,
        },
        Condition::ServerTimeIn {
            start: None,
            end: Some(now + HOUR),
        },
    ];
    wallet
        .put_record(&target, &value(&["a", "b"]), conditions.clone())
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let last = s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(last.conditions, conditions);
    assert!(last.held);
}

async fn version_of(app: &App, key: &[u8; 32]) -> RecordVersion {
    app.shared_record(key).await.unwrap().unwrap().version
}

#[tokio::test]
async fn test_records_flagged_rule_is_cut_to_its_bound() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // A rule of two-byte characters, well over the bound.
    *s.protocol.pad.lock().unwrap() = 300;
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let report = phone.receive(None).await.unwrap();
    let reason = report
        .events
        .iter()
        .find_map(|e| match e {
            AppEvent::WriteFlagged { reason, .. } => Some(reason.clone()),
            _ => None,
        })
        .unwrap();
    assert!(
        reason.len() <= MAX_REGRESSION_REASON_BYTES,
        "{}",
        reason.len()
    );
    assert!(reason.starts_with("sample: an item seen was dropped"));
}

#[tokio::test]
async fn test_records_flagged_write_is_refused_on_use_and_followed() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    assert_eq!(
        ids(phone
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        vec!["a", "b"]
    );
    // The wallet drops an item the phone has seen.
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        report.events.iter().any(
            |e| matches!(e, AppEvent::WriteFlagged { writer, .. } if *writer == wallet.app_id())
        ),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.flagged);
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    let flagged = phone.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1);
    assert_eq!(flagged[0].writer, wallet.app_id());
    // The phone's next write builds on the flagged one and puts back what it trusts.
    let written = phone
        .update_record(&target, vec![], |current| {
            let mut all = ids(current);
            all.push("c".into());
            let all: Vec<&str> = all.iter().map(String::as_str).collect();
            Some(value(&all))
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ids(written.content.value()), vec!["a", "b", "c"]);
    assert!(!written.flagged);
    // A write that drops nothing is taken.
    wallet.receive(None).await.unwrap();
    wallet
        .put_record(&target, &value(&["a", "b", "c", "d"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.flagged);
    assert_eq!(ids(held.content.value()), vec!["a", "b", "c", "d"]);
}

/// A delayed read between the content taken and the later refused write describes that
/// earlier snapshot. The repair builds directly on the refused write, also after restart.
#[tokio::test]
async fn test_records_followed_write_survives_an_overtaken_read_and_reload() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.read_record(&target).await.unwrap();
    let middle = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let earlier = phone.client.record(&held.key).await.unwrap();
    let refused = wallet
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    let displayed = phone.read_record(&target).await.unwrap().unwrap();
    assert!(displayed.flagged);
    assert_eq!(displayed.content, held.content);

    let at = crate::app::records::CurrentAt::Answer(RecordVersion::new(
        earlier.head.generation,
        earlier.head.seq,
    ));
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &earlier.view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &held.key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    assert!(
        matches!(read, crate::app::records::WriteRead::Overtaken(w, _) if w.version == middle.version)
    );
    phone.commit(tx).await.unwrap();
    assert_eq!(
        phone.shared_record(&held.key).await.unwrap(),
        Some(displayed.clone())
    );
    let id = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(
        phone.shared_record(&held.key).await.unwrap(),
        Some(displayed)
    );
    let condition = phone.record_condition(&held.key).await.unwrap();
    assert_eq!(
        condition,
        Condition::RecordVersion {
            key: held.key,
            version: refused.version
        }
    );
    let repaired = phone
        .put_record(&target, &value(&["a", "b", "c"]), vec![condition])
        .await
        .unwrap();
    let applied = s.w.dispatch.record(&held.key).unwrap();
    let signed = SignedOp::peek(&applied.op).unwrap();
    assert!(
        matches!(&signed.body().kind, OpKind::RecordPut(p) if p.expected_version == refused.version)
    );
    assert_eq!(applied.state.version, repaired.version);
    assert!(!repaired.flagged && !repaired.not_taken);
    assert_eq!(ids(repaired.content.value()), ["a", "b", "c"]);
}

/// Two devices prepared distinct creates before a loss. Each is applied by an upload
/// to a successor service. Their lower-bound versions match, their applications differ.
#[tokio::test]
async fn test_records_followed_upload_keeps_its_application_across_an_earlier_view() {
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("uploaded");
    let key = phone.record_key(&target).unwrap();
    let mut uploads = Vec::new();
    for (writer, text) in [(&mut wallet, "one"), (&mut phone, "two")] {
        let op = writer
            .record_op(&target, Some(&value(&[text])), vec![])
            .await
            .unwrap();
        let batch = writer.sign_ops(vec![op], None).unwrap();
        uploads.push(RecoveryUpload {
            records: vec![UploadedOp {
                op: batch.ops()[0].signed().clone(),
                cert: writer.cert().signed().clone(),
                proof: None,
            }],
            ..Default::default()
        });
    }
    let mut views = Vec::new();
    for (lost, upload) in [1, 2].into_iter().zip(uploads) {
        let prev = s.w.dispatch.identity_doc().unwrap().hash();
        let doc =
            s.w.signer
                .sign_next(|body| {
                    body.generation = lost + 1;
                    body.recovery_from = Some(lost);
                })
                .unwrap();
        s.w.dispatch.recover_in_place(&doc, prev).unwrap();
        wallet.receive(None).await.unwrap();
        let answer = wallet.client.recovery_upload(&upload, false).await.unwrap();
        assert!(answer.result.unwrap().records.contains(&key));
        let observed = s.protocol.bases.lock().unwrap().len();
        phone.receive(None).await.unwrap();
        phone.read_record(&target).await.unwrap();
        let current = phone.client.record(&key).await.unwrap();
        if lost == 1 {
            assert_eq!(current.view.key, key);
            assert_eq!(current.view.writer, wallet.app_id());
            assert_eq!(current.view.op, upload.records[0].op);
            assert!(current.view.proof.is_none());
            assert_eq!(
                s.protocol.bases.lock().unwrap()[observed..],
                [WriteBase {
                    repair: None,
                    expected_version: RecordVersion::NONE,
                    held: true,
                    conditions: Vec::new(),
                    written_at_ms: None,
                }]
            );
        }
        views.push(current);
    }
    let [first, later] = &views[..] else {
        unreachable!()
    };
    assert_eq!(
        (first.view.generation, first.view.version),
        (later.view.generation, later.view.version)
    );
    assert_ne!(first.view.revision, later.view.revision);
    let condition = Condition::RecordCurrent {
        key,
        revision: later.view.revision,
        deleted: false,
    };
    assert_eq!(phone.record_condition(&key).await.unwrap(), condition);
    let displayed = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(displayed.different_write_at_held_version);
    assert_eq!(ids(displayed.content.value()), ["one"]);
    let mut tx = phone.tx().unwrap();
    let at = crate::app::records::CurrentAt::Answer(RecordVersion::new(
        first.head.generation,
        first.head.seq,
    ));
    let read = phone
        .take_view(
            &first.view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    assert!(matches!(
        read,
        crate::app::records::WriteRead::Overtaken(..)
    ));
    phone.commit(tx).await.unwrap();
    let id = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(displayed));
    assert_eq!(phone.record_condition(&key).await.unwrap(), condition);
    if phone.reconcile_mode() {
        phone.end_reconcile_all().await.unwrap();
    }
    let taken = phone
        .put_record(&target, &value(&["one", "two"]), vec![])
        .await
        .unwrap();
    assert!(!taken.different_write_at_held_version);
    let signed = SignedOp::peek(&s.w.dispatch.record(&key).unwrap().op).unwrap();
    assert!(signed.body().conditions.contains(&condition));
}

/// A service-only read, a proved read of the same write, and a later proofless repeat
/// all concern one operation. Only the proved read authenticates its version.
#[tokio::test]
async fn test_records_followed_proof_upgrades_and_survives_a_proofless_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.read_record(&target).await.unwrap();
    *s.protocol.forbidden.lock().unwrap() = Some("b".into());
    s.w.clock.advance_ms(1_000);
    let refused = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let proved = s.w.dispatch.record(&held.key).unwrap().proof.unwrap();
    for (with_proof, authenticated) in [(false, false), (true, true), (false, true)] {
        s.w.dispatch.lock().shared.hide_proofs = !with_proof;
        let displayed = phone.read_record(&target).await.unwrap().unwrap();
        assert_eq!(displayed.content, held.content);
        assert_eq!(displayed.version, held.version);
        assert_eq!(displayed.authenticated, held.authenticated);
        assert_eq!(displayed.written_at_ms, held.written_at_ms);
        assert!(displayed.flagged);
        let stored =
            serde_json::to_value(phone.held_record(&held.key).await.unwrap().unwrap()).unwrap();
        let f = &stored["follow"];
        assert_eq!(
            f["version"]["expected"],
            json!([held.version.generation, held.version.version])
        );
        if authenticated {
            assert_eq!(f["version"]["authenticated"], true);
            assert_eq!(f["proof"], json!(proved));
        } else {
            assert_eq!(f["version"]["authenticated"], false);
            assert!(f["proof"].is_null());
        }
    }
    let id = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let stored =
        serde_json::to_value(phone.held_record(&held.key).await.unwrap().unwrap()).unwrap();
    assert_eq!(stored["follow"]["proof"], json!(proved));
    assert_eq!(stored["follow"]["version"]["authenticated"], true);
    assert_eq!(
        phone.record_condition(&held.key).await.unwrap(),
        Condition::RecordVersion {
            key: held.key,
            version: refused.version
        }
    );
    // Local reopening and the previous-install reader decode the same record fields.
    let mut mismatched = stored;
    mismatched["follow"]["applied"] = mismatched["applied"].clone();
    assert!(serde_json::from_value::<crate::app::records::HeldRecord>(mismatched).is_err());
    *s.protocol.forbidden.lock().unwrap() = None;
    let promoted = phone.read_record(&target).await.unwrap().unwrap();
    assert!(promoted.authenticated && !promoted.flagged && !promoted.not_taken);
    assert_eq!(ids(promoted.content.value()), ["a", "b"]);
    let stored =
        serde_json::to_value(phone.held_record(&held.key).await.unwrap().unwrap()).unwrap();
    assert!(stored["follow"].is_null());
    assert_eq!(stored["proof"], json!(proved));
}

#[tokio::test]
async fn test_current_collection_uses_completed_pages_and_subsequent_writes() {
    // More records than one read lists, one a page.
    let records = crate::app::LISTING_PAGES_PER_READ as usize + 2;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    for n in 0..records {
        let name = format!("item-{n}");
        writer
            .put_record(&s.target(&name), &value(&[&name]), vec![])
            .await
            .unwrap();
    }
    let page_bytes = s.w.dispatch.lock().max_page_bytes;
    s.w.dispatch.lock().max_page_bytes = 1;
    let mut reader = s.join("phone").await;
    let partial = reader.receive(None).await.unwrap();
    assert!(
        reader
            .current_collection(&items(), &partial)
            .await
            .unwrap()
            .is_none()
    );
    s.w.dispatch.lock().max_page_bytes = page_bytes;
    let report = reader.receive(None).await.unwrap();
    let listed = s.w.dispatch.lock().shared.listings;
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.identity, reader.identity());
    assert_eq!(current.live.len(), records);
    assert!(current.uncertain_keys.is_empty());
    assert!(
        writer
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );

    let local = s.target("new-local");
    reader
        .put_record(&local, &value(&["placed"]), vec![])
        .await
        .unwrap();
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.live.len(), records + 1);
    assert!(current.uncertain_keys.is_empty());
    reader.delete_record(&local, vec![]).await.unwrap();
    assert_eq!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .unwrap()
            .live
            .len(),
        records
    );
    assert_eq!(s.w.dispatch.lock().shared.listings, listed);

    writer
        .delete_record(&s.target("item-3"), vec![])
        .await
        .unwrap();
    let later = reader.receive(None).await.unwrap();
    assert!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    let current = reader
        .current_collection(&items(), &later)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(current.live.len(), records - 1);
    assert!(current.uncertain_keys.is_empty());
}

#[tokio::test]
async fn test_current_collection_keeps_an_unaccepted_member_and_excludes_a_listed_absence() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let accepted = s.target("accepted");
    let paused = s.target("paused");
    for (target, item) in [(&accepted, "a"), (&paused, "b")] {
        writer
            .put_record(target, &value(&[item]), vec![])
            .await
            .unwrap();
    }
    *s.protocol.forbidden.lock().unwrap() = Some("b".into());
    let mut reader = s.join("phone").await;
    let report = reader.receive(None).await.unwrap();
    let current = reader
        .current_collection(&items(), &report)
        .await
        .unwrap()
        .unwrap();
    let key = reader.record_key(&accepted).unwrap();
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert_eq!(
        current.uncertain_keys,
        [reader.record_key(&paused).unwrap()]
    );

    writer.delete_record(&accepted, vec![]).await.unwrap();
    assert!(!reader.list_collections().await.unwrap());
    assert_eq!(
        ids(reader
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a"]
    );
    assert!(
        reader
            .current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    let latest = reader.receive(None).await.unwrap();
    let current = reader
        .current_collection(&items(), &latest)
        .await
        .unwrap()
        .unwrap();
    assert!(current.live.is_empty());
    assert_eq!(
        current.uncertain_keys,
        [reader.record_key(&paused).unwrap()]
    );
}

#[tokio::test]
async fn test_records_listed_at_join_and_other_collections_left_alone() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    // A collection the protocol doesn't name: the phone takes nothing of it.
    let other = RecordTarget::new(
        Collection::new("sample.other", Policy::new("sample-a", &["sample-a"])),
        b"n2",
    );
    assert!(matches!(
        wallet.put_record(&other, &value(&["z"]), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(
        s.w.dispatch
            .record(&wallet.record_key(&other).unwrap())
            .is_none()
    );
    let entry = wallet
        .record_op(&other, Some(&value(&["z"])), vec![])
        .await
        .unwrap();
    wallet
        .submit_batch(crate::app::OpBatch::new().entry(entry))
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The explicit GET can name the foreign record exactly. Its signed address is
    // consistent but the reader has no registered collection for it (Dispatch wire 6.2).
    assert!(phone.read_record(&other).await.unwrap().is_none());
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let other_key = phone.record_key(&other).unwrap();
    assert!(phone.shared_record(&other_key).await.unwrap().is_none());
}

#[tokio::test]
async fn test_records_missed_item_lists_the_collections_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    let before = listings(&s);
    app.receive(None).await.unwrap();
    assert_eq!(listings(&s), before);
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    app.receive(None).await.unwrap();
    assert_eq!(listings(&s), before + 1);
}

#[tokio::test]
async fn test_records_same_write_without_its_proof_stays_authenticated() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    // The Dispatch serves the older write again, without its proof.
    {
        let mut inner = s.w.dispatch.lock();
        inner.shared.hide_proofs = true;
    }
    phone.read_record(&target).await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap().unwrap(), held);
}

#[tokio::test]
async fn test_records_older_write_shown_as_newer_without_a_proof_is_not_taken() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    let older = s.w.dispatch.record(&key).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    // The Dispatch shows the first write again, at a version past the newest, without proof.
    {
        let mut inner = s.w.dispatch.lock();
        let mut replayed = older;
        replayed.state.version = pubky_dispatch_core::ops::RecordVersion::new(1, 999);
        inner.shared.records.insert(key, replayed);
        inner.shared.hide_proofs = true;
    }
    phone.read_record(&target).await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap().unwrap(), held);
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
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    let older = s.w.dispatch.record(&key).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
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

/// An older write than the one held, both versions authenticated, shown by an answer
/// current past the held write, is the Dispatch going back on its state: the app raises the
/// alarm itself (Dispatch spec 10.1, 10.3).
#[tokio::test]
async fn test_records_older_authenticated_write_shown_current_raises_the_alarm() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    show_older(&s, &phone, &target, older, true);
    let read = phone.read_record_fresh(&target).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
    assert!(matches!(phone.alarm(), Some(Alarm::Rollback { .. })));
}

/// An answer whose head is before the held write was overtaken by it: the read keeps the
/// held write and hands the shown one over apart from an older one, with what the answer is
/// current at, and nothing about the record's divergence changes (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_overtaken_answer_is_handed_apart_from_an_older_one() {
    let (s, _wallet, mut phone, target, held, older) = older_write_held().await;
    let at = older.seq;
    let shown = older.state.version;
    show_older(&s, &phone, &target, older, true);
    // The overtaken view says the record is divergent: that says nothing of it now.
    let key = phone.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .divergent
        .insert(key, vec![[1; 32].into()]);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(at),
        forked: false,
    });
    phone.take_events();
    let read = phone.read_record_fresh(&target).await.unwrap();
    let RecordRead::Kept {
        record,
        reason: KeptReason::Overtaken { write, current_at },
    } = read
    else {
        panic!("{read:?}");
    };
    assert_eq!(record, Some(held));
    assert_eq!(write.version, shown);
    assert!(write.authenticated);
    assert_eq!(current_at.version, at);
    assert!(phone.alarm().is_none());
    let events = phone.take_events();
    assert!(!events.iter().any(|e| matches!(
        e,
        AppEvent::RecordShownOlder { .. } | AppEvent::RecordDivergent { .. }
    )));
    assert!(!phone.shared_record(&key).await.unwrap().unwrap().divergent);
}

/// A read whose head contradicts the verified chain at its `seq` is the Dispatch's fork: the
/// app raises the rollback alarm before it judges the view (Dispatch spec 10.1).
#[tokio::test]
async fn test_records_read_with_a_forked_head_raises_the_alarm() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    let at = older.seq;
    show_older(&s, &phone, &target, older, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(at),
        forked: true,
    });
    let read = phone.read_record_fresh(&target).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
}

/// A record read without a head isn't the service's answer (Dispatch wire 7.1): it is refused,
/// never read as an older write.
#[tokio::test]
async fn test_records_read_without_a_head_is_refused() {
    let (s, _wallet, mut phone, target, held, older) = older_write_held().await;
    show_older(&s, &phone, &target, older, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: None,
        forked: false,
    });
    let read = phone.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            &read,
            RecordRead::Kept {
                record: Some(kept),
                reason: KeptReason::Unreachable(_),
            } if *kept == held
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none());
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

/// Two views of one key on one list page are each judged against what the other left: a
/// page that shows the newer write and then an older one, both authenticated, is the
/// Dispatch's rollback, never the older write taken over the newer (Dispatch spec 10.1, 10.3).
#[tokio::test]
async fn test_records_two_views_of_one_key_on_a_page_are_judged_together() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let first = raw_view(&wallet, &key).await;
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let second = raw_view(&wallet, &key).await;
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records?collection".into(),
        member: "records".into(),
        value: json!([second, first]),
    });
    let listed = phone.list_collection(&items()).await;
    assert!(
        matches!(listed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{listed:?}"
    );
    let held = phone.shared_record(&key).await.unwrap();
    assert!(held.is_none_or(|held| ids(held.content.value()) == ["a", "b"]));
}

/// An older write whose version is only the Dispatch's word is kept apart from the held one:
/// the read keeps the held write and hands the older one over with its version, item hash
/// and writer, and that the version isn't authenticated (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_older_unauthenticated_write_is_handed_as_older() {
    let (s, wallet, mut phone, target, held, older) = older_write_held().await;
    show_older(&s, &phone, &target, older.clone(), false);
    let key = phone.record_key(&target).unwrap();
    let RecordRead::Kept {
        record,
        reason: KeptReason::Older(write),
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("not kept as older");
    };
    assert_eq!(record, Some(held));
    assert_eq!(write.version, older.state.version);
    assert!(!write.authenticated);
    assert_eq!(
        write.item_hash,
        SignedOp::peek(&older.op).unwrap().item_hash().unwrap()
    );
    assert_eq!(write.writer, wallet.app_id());
    assert!(phone.alarm().is_none());
    // A listing that shows it tells it too.
    phone.take_events();
    phone.list_collection(&items()).await.unwrap();
    assert!(phone.take_events().iter().any(
        |e| matches!(e, AppEvent::RecordShownOlder { key: k, write: w } if *k == key && *w == write)
    ));
}

/// After a provider loss declared at the same service, under its same key, the lost
/// generation's proofs verify with the key the new generation names but date nothing (Dispatch
/// wire 3.3, 6.2 step 2): an older write the Dispatch shows with such a proof is only the
/// Dispatch's word, handed over as older, never a rollback.
#[tokio::test]
async fn test_records_lost_generation_proof_under_the_same_key_is_no_rollback() {
    let (s, _wallet, mut phone, target, _, older) = older_write_held().await;
    let key = s.w.dispatch.service_key();
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.inbox = pubky_dispatch_core::records::Inbox::new(ORIGIN, key);
                body.recovery_from = Some(1);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    phone.receive(None).await.unwrap();
    assert_eq!(phone.cursor().generation, 2);
    show_older(&s, &phone, &target, older, true);
    let read = phone.read_record_fresh(&target).await;
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                reason: KeptReason::Older(write),
                ..
            }) if !write.authenticated
        ),
        "{read:?}"
    );
}

/// The protocol's check is handed the service time the newer write's stub or proof dates it
/// at, not the time the app reads it: from a read, and from the feed.
#[tokio::test]
async fn test_records_regression_base_carries_the_write_time() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let first = s.w.clock.now_ms();
    s.w.clock.advance_ms(60_000);
    phone.read_record(&target).await.unwrap();
    let last = || s.protocol.bases.lock().unwrap().last().unwrap().clone();
    assert_eq!(last().written_at_ms, Some(first));
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let second = s.w.clock.now_ms();
    s.w.clock.advance_ms(60_000);
    phone.receive(None).await.unwrap();
    assert_eq!(last().written_at_ms, Some(second));
    assert_ne!(first, second);
}

/// The protocol's check runs on the first write the app reads of a record too, against
/// nothing seen: a write that fails it is flagged with the app that signed it, its value not
/// trusted, and the app's repair builds on its version and lands (Dispatch spec 8.2); a first
/// write that passes is taken.
#[tokio::test]
async fn test_records_regression_check_runs_on_a_first_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    *s.protocol.forbidden.lock().unwrap() = Some("x".into());
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["x"]), vec![])
        .await
        .unwrap();
    let refused = s.w.dispatch.record(&key).unwrap().state.version;
    phone.take_events();
    let RecordRead::Kept {
        record: Some(held),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("not kept as refused");
    };
    assert!(held.flagged);
    assert_eq!(held.content, RecordContent::Unreadable(Unopened::Refused));
    assert!(flagged_by(&phone.take_events(), &key, wallet.app_id()));
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held.clone()),
            reason: KeptReason::Refused
        }
    );
    let id = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused
        }
    );
    // The repair builds on the refused write's version, and lands.
    let repaired = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(!repaired.flagged);
    assert!(repaired.version > refused);
    let op = SignedOp::peek(&s.w.dispatch.record(&key).unwrap().op).unwrap();
    let OpKind::RecordPut(put) = &op.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, refused);
    let other = s.target("n2");
    wallet
        .put_record(&other, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        phone.read_record_fresh(&other).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

#[tokio::test]
async fn test_records_first_refusal_after_writer_removal_keeps_the_version() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let writer = wallet.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != writer);
        body.removed.push(RemovedApp {
            app_id: writer,
            distrust_from: START - HOUR,
        });
    });
    phone.refresh_identity().await.unwrap();
    check_refused_first_write(
        &s,
        phone,
        &target,
        Unopened::Refused,
        "Dispatch wire 6.2 step 4: a removed app's write after distrust_from",
    )
    .await;
}

#[tokio::test]
async fn test_records_first_unopenable_write_keeps_the_version() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    put_unopenable_record(&s, &mut wallet, &target).await;
    check_refused_first_write(
        &s,
        phone,
        &target,
        Unopened::DoesNotOpen,
        "Dispatch wire 6.2 step 7: the value doesn't open",
    )
    .await;
}

/// A proof for the same refused operation strengthens its public metadata, never its value.
#[tokio::test]
async fn test_records_first_refused_write_promotes_authenticated_metadata() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_unopenable_record(&s, &mut wallet, &target).await;
    let key = phone.record_key(&target).unwrap();
    let original = s.w.dispatch.record(&key).unwrap();
    let written_at_ms = s.w.clock.now_ms();
    let shown = RecordVersion::new(
        original.state.version.generation,
        original.state.version.version + 1,
    );
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records/".into(),
        member: "version".into(),
        value: json!(shown.version),
    });
    let RecordRead::Kept {
        record: Some(first),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("the value does not open");
    };
    assert_eq!(first.version, shown);
    assert!(!first.authenticated);
    assert_eq!(first.written_at_ms, None);
    assert_eq!(
        first.content,
        RecordContent::Unreadable(Unopened::DoesNotOpen)
    );
    assert!(first.flagged && !first.not_taken);

    s.w.dispatch.lock().shared.hide_proofs = false;
    let RecordRead::Kept {
        record: Some(proved),
        reason: KeptReason::Refused,
    } = phone.read_record_fresh(&target).await.unwrap()
    else {
        panic!("the same value still does not open");
    };
    assert_eq!(proved.version, original.state.version);
    assert!(proved.authenticated);
    assert_eq!(proved.written_at_ms, Some(written_at_ms));
    assert_eq!(proved.content, first.content);
    assert_eq!(proved.writer, first.writer);
    assert_eq!(proved.policy, first.policy);
    assert!(proved.flagged && !proved.not_taken);
    assert!(phone.record_seen(&key).await.unwrap().is_none());
    let held = serde_json::to_value(phone.held_record(&key).await.unwrap().unwrap()).unwrap();
    let body = String::from_utf8(original.op.body_bytes().unwrap()).unwrap();
    assert_eq!(
        held["op"],
        json!({ "body": format!(":{body}"), "sig": original.op.sig })
    );
    assert_eq!(held["cert"], json!(original.cert));
    assert_eq!(held["proof"], json!(original.proof));

    s.w.dispatch.lock().shared.hide_proofs = true;
    let expected = RecordRead::Kept {
        record: Some(proved.clone()),
        reason: KeptReason::Refused,
    };
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), expected);
    let id = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(
        phone.shared_record(&key).await.unwrap(),
        Some(proved.clone())
    );
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), expected);
    phone.reopen_unreadable().await.unwrap();
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(proved));
    assert_eq!(
        phone.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: original.state.version,
        }
    );
    assert!(phone.record_seen(&key).await.unwrap().is_none());
    let repaired = phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&current.op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, original.state.version);
    assert_eq!(signed.body().app_id, Some(phone.app_id()));
    assert_eq!(ids(repaired.content.value()), ["b"]);
    assert!(!repaired.flagged && !repaired.not_taken);
}

async fn put_unopenable_record(s: &Setup, wallet: &mut App, target: &RecordTarget) {
    let (_, OpKind::RecordPut(mut put)) = wallet
        .record_op(target, Some(&value(&["a"])), vec![])
        .await
        .unwrap()
    else {
        panic!("a record write");
    };
    // A trusted writer's sealed fixture uses a different key. Its signature, service
    // version and placement remain valid, but its content cannot be used.
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        &value(&["a"]),
    )
    .unwrap();
    s.w.dispatch
        .app_op(&app_keys("wallet"), OpKind::RecordPut(put))
        .unwrap();
}

async fn check_refused_first_write(
    s: &Setup,
    mut phone: App,
    target: &RecordTarget,
    unopened: Unopened,
    rule: &str,
) {
    let key = phone.record_key(target).unwrap();
    let original = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&original.op).unwrap();
    let writer = signed.body().app_id.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    let mut first = None;
    for reload in [false, false, true] {
        if reload {
            let id = phone.app_id();
            drop(phone);
            phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        let read = phone.read_record_fresh(target).await.unwrap();
        let RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused,
        } = &read
        else {
            panic!("{read:?}");
        };
        assert_eq!(held.version, original.state.version);
        assert!(held.authenticated);
        assert_eq!(held.writer, writer);
        assert_eq!(held.content, RecordContent::Unreadable(unopened));
        assert!(held.flagged && !held.not_taken);
        assert!(phone.record_seen(&key).await.unwrap().is_none());
        let flags = phone.flagged_writes().await.unwrap();
        assert_eq!(flags.len(), 1);
        assert_eq!(flags[0].writer, writer);
        assert_eq!(flags[0].reason, rule);
        assert_eq!(
            phone.record_condition(&key).await.unwrap(),
            Condition::RecordVersion {
                key,
                version: original.state.version
            }
        );
        if let Some(first) = &first {
            assert_eq!(&read, first);
        } else {
            first = Some(read);
        }
    }
    let repaired = phone
        .put_record(target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    let signed = SignedOp::peek(&current.op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("a record write");
    };
    assert_eq!(put.expected_version, original.state.version);
    assert_eq!(signed.body().app_id, Some(phone.app_id()));
    assert!(!repaired.flagged && !repaired.not_taken);
    assert_eq!(ids(repaired.content.value()), ["b"]);
    assert_eq!(
        phone.read_record_fresh(target).await.unwrap(),
        RecordRead::Fresh(repaired)
    );
}

async fn assert_refused_version(app: &App, key: &[u8; 32]) {
    let held = app.shared_record(key).await.unwrap().unwrap();
    assert!(!held.version.is_none());
    assert!(held.flagged && !held.not_taken);
    assert_eq!(held.content, RecordContent::Unreadable(Unopened::Refused));
    assert!(app.record_seen(key).await.unwrap().is_none());
}

#[tokio::test]
async fn test_records_write_by_a_removed_app_after_distrust_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    // The signer removes the wallet, distrusted from an hour ago, and publishes the document
    // before the Dispatch takes it: the wallet's write the Dispatch still accepts has no
    // standing for the phone, which read the document first.
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from: START - HOUR,
                })
            })
            .unwrap();
    wallet
        .put_record(&target, &value(&["a", "z"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.dispatch.deliver_identity(&doc).unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    let flagged = phone.flagged_writes().await.unwrap();
    assert!(
        flagged
            .iter()
            .any(|f| f.writer == me && f.reason.contains("distrust")),
        "{flagged:?}"
    );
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

/// A record read with `sample-a` and written with `sample-b`.
fn read_beside_write_target(s: &Setup) -> RecordTarget {
    let collection = Collection::new("sample.items", Policy::new("sample-a", &["sample-b"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![collection.clone()]);
    RecordTarget::new(collection, b"shared")
}

/// An app with a write scope and no read scope signs no record write, neither one the client
/// seals nor one put into a batch as it is (Dispatch wire 6.2).
#[tokio::test]
async fn test_record_write_needs_the_read_scope() {
    let s = Setup::new();
    let target = read_beside_write_target(&s);
    let mut blind = join_scoped(&s, "blind", &["sample-b"]).await;
    let mut editor = join_scoped(&s, "editor", &["sample-a", "sample-b"]).await;
    let (_, sealed) = editor
        .record_op(&target, Some(&value(&["a"])), vec![])
        .await
        .unwrap();
    let sent = s.w.dispatch.applied().len();
    assert!(matches!(
        blind.record_op(&target, Some(&value(&["a"])), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(matches!(
        blind.submit_batch(OpBatch::new().op(sealed.clone())).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), sent);
    editor
        .submit_batch(OpBatch::new().op(sealed))
        .await
        .unwrap();
}

/// A faulty service chains a sealed value as a write by an app that was handed it, and that
/// holds a write scope without the read scope. The reader keeps the value it holds and names
/// the writer; the same operation by an app with both scopes is taken (Dispatch wire 6.2
/// "Accepting a write" step 5).
#[tokio::test]
async fn test_record_reader_refuses_a_writer_without_the_read_scope() {
    let s = Setup::new();
    let target = read_beside_write_target(&s);
    let mut editor = join_scoped(&s, "editor", &["sample-a", "sample-b"]).await;
    let blind = join_scoped(&s, "blind", &["sample-b"]).await;
    let mut reader = join_scoped(&s, "reader", &["sample-a"]).await;
    let held = editor
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let (_, sealed) = editor
        .record_op(&target, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    reader.receive(None).await.unwrap();
    for (name, app, taken) in [("blind", &blind, false), ("editor", &editor, true)] {
        let seq =
            s.w.dispatch
                .chain_unchecked(&app_keys(name), Some(app.app_id()), sealed.clone())
                .unwrap();
        let read = read_chained_record(&s, &mut reader, seq).await.unwrap();
        assert_eq!(read == crate::app::records::WriteRead::Taken, taken);
        let shown = reader.shared_record(&held.key).await.unwrap().unwrap();
        assert_eq!(ids(shown.content.value()).len(), if taken { 2 } else { 1 });
        let flagged = reader.flagged_writes().await.unwrap();
        assert_eq!(flagged.len(), 1);
        assert_eq!(flagged[0].writer, blind.app_id());
    }
}

#[tokio::test]
async fn test_record_address_later_app_uses_the_held_blind() {
    let s = Setup::new();
    let mut first = s.join("wallet").await;
    let target = s.target("shared");
    let written = first
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let mut later = s.join("phone").await;
    assert_eq!(
        items().id(&first.identity(), first.naming_key()),
        items().id(&later.identity(), later.naming_key())
    );
    assert_eq!(written.key, later.record_key(&target).unwrap());
    later.list_collection(&items()).await.unwrap();
    assert_eq!(
        ids(later
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a"]
    );
    // The listing supplied the witness. No natural key is passed to this writer.
    let entry = later
        .held_record_op(&written.key, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    later
        .submit_batch(OpBatch::new().entry(entry))
        .await
        .unwrap();
    assert_eq!(
        ids(first
            .read_record(&target)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a", "b"]
    );
    assert!(later.held_record_op(&[0; 32], None, vec![]).await.is_err());
}

#[tokio::test]
async fn test_record_address_get_rejects_a_different_known_natural_key() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("first");
    let key = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    // A valid signed view at K passes the policy and address checks. Only the local
    // natural key distinguishes these two reads (Dispatch wire 6.2 step 3).
    reader
        .fetch_record(&key, &target.collection, Some(b"second"))
        .await
        .unwrap();
    assert!(reader.shared_record(&key).await.unwrap().is_none());
    assert_eq!(reader.flagged_writes().await.unwrap().len(), 1);
    assert!(reader.read_record(&target).await.unwrap().is_some());
}

#[tokio::test]
async fn test_record_address_reopen_requires_the_signed_blind() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let key = app
        .put_record(&s.target("entry"), &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let row = super::super::records::record_key_of(&key);
    let stored: serde_json::Value = app.reader().get(&row).await.unwrap().unwrap();
    assert!(app.shared_record(&key).await.unwrap().is_some());
    for blind in [None, Some(json!(pubky_dispatch_core::enc::b64(&[0; 32])))] {
        let mut damaged = stored.clone();
        let fields = damaged.as_object_mut().unwrap();
        fields.remove("blinded_key");
        if let Some(blind) = blind {
            fields.insert("blinded_key".into(), blind);
        }
        let mut tx = app.tx().unwrap();
        tx.put(&row, &damaged).unwrap();
        app.commit(tx).await.unwrap();
        assert!(matches!(
            app.shared_record(&key).await,
            Err(AppError::Store(crate::StoreError::Corrupt))
        ));
    }
}

#[tokio::test]
async fn test_record_address_survives_data_epoch_and_both_restores() {
    let s = Setup::new();
    let target = s.target("stable");
    let mut app = s.join("wallet").await;
    let address = |app: &App| {
        (
            items().id(&app.identity(), app.naming_key()),
            app.record_key(&target).unwrap(),
        )
    };
    let first = address(&app);
    app.put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let blind = app.naming_key().record_blind(&first.0, &target.natural_key);
    let old_key = app.scope_key(1, "sample-a").unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, app.cert());
    app.receive(None).await.unwrap();
    assert_ne!(app.scope_key(2, "sample-a").unwrap(), old_key);
    assert_eq!(address(&app), first);
    let backup = app.backup().await.unwrap();
    for env in [s.env_on(Arc::new(MemoryStore::new())), s.env()] {
        let mut app = App::restore(env, s.protocol.clone(), World::config(), &backup)
            .await
            .unwrap();
        assert_eq!(address(&app), first);
        let context = crate::app::RestoreContext::new(
            app.identity(),
            app.app_id(),
            app.naming_key(),
            app.cert(),
        );
        assert_eq!(context.collection_id(&items().name), first.0);
        assert_eq!(context.record_blind(&first.0, &target.natural_key), blind);
        app.list_collection(&items()).await.unwrap();
        let (_, op) = app.held_record_op(&first.1, None, vec![]).await.unwrap();
        let OpKind::RecordPut(delete) = op else {
            unreachable!()
        };
        assert_eq!((delete.key, delete.id_inputs.blinded_key), (first.1, blind));
    }
}

/// A creator and an updater operate on the same permanent named record. Both verify
/// the original application on read, including the creator after reloading its store.
#[tokio::test]
async fn test_records_split_role_create_and_update_the_same_record() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut updater = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    assert!(matches!(
        updater.put_record(&target, &value(&["a"]), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    creator
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = creator.record_key(&target).unwrap();
    assert_eq!(updater.record_key(&target).unwrap(), key);
    assert!(
        matches!(updater.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["a"])
    );
    assert!(matches!(
        creator
            .put_record(&target, &value(&["a", "b"]), vec![])
            .await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    updater
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();

    let mut creator = App::load(
        s.env(),
        s.protocol.clone(),
        World::config(),
        creator.app_id(),
    )
    .await
    .unwrap();
    assert!(
        matches!(creator.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["a", "b"])
    );
    let ops = s.w.dispatch.applied();
    let writes: Vec<_> = ops
        .iter()
        .filter_map(|op| match &op.body().kind {
            OpKind::RecordPut(put) if put.key == key => Some(put),
            _ => None,
        })
        .collect();
    assert_eq!(writes.len(), 2);
    assert!(writes[0].expected_version.is_none());
    assert!(!writes[1].expected_version.is_none());
    assert_eq!(writes[0].id_inputs, writes[1].id_inputs);
}

#[tokio::test]
async fn test_rule_reader_automatic_update_undated() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut editor = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    let original = creator
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    lose_service(&s, 1);
    creator.refresh_identity().await.unwrap();
    creator.receive(None).await.unwrap();
    editor.refresh_identity().await.unwrap();
    editor.follow_provider().await.unwrap();
    let upload = editor.client.record(&original.key).await.unwrap().view;
    assert_eq!(upload.revision.generation, 2);
    assert!(upload.proof.is_none());
    assert!(matches!(
        editor.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let id = editor.app_id();
    drop(editor);
    let mut editor = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let mut called = false;
    let Some(updated) = editor
        .update_record(&target, vec![], |prior| {
            called = true;
            assert_eq!(ids(prior), ["first"]);
            Some(value(&["next"]))
        })
        .await
        .unwrap()
    else {
        panic!("expected an update")
    };
    assert!(called);
    assert_eq!(ids(updated.content.value()), ["next"]);
    let signed = SignedOp::peek(&s.w.dispatch.record(&original.key).unwrap().op).unwrap();
    let OpKind::RecordPut(put) = &signed.body().kind else {
        panic!("expected an update")
    };
    assert_eq!(
        put.expected_version,
        RecordVersion::new(upload.generation, upload.version)
    );
    assert_eq!(
        signed.body().conditions,
        [Condition::RecordCurrent {
            key: original.key,
            revision: upload.revision,
            deleted: false,
        }]
    );
}

#[tokio::test]
async fn test_rule_reader_views_undated() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut reader = join_scoped(&s, "phone", &["sample-a"]).await;
    writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    assert!(matches!(
        reader.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let key = reader.record_key(&target).unwrap();
    let accepted = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(!accepted.not_taken && !accepted.flagged);
    assert_eq!(ids(accepted.content.value()), ["original"]);
    let mut reader = App::load(
        s.env(),
        s.protocol.clone(),
        World::config(),
        reader.app_id(),
    )
    .await
    .unwrap();
    assert!(matches!(
        reader.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    s.w.dispatch.lock().shared.hide_proofs = false;
    assert!(
        matches!(reader.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(record)
        if ids(record.content.value()) == ["original"])
    );
}

#[tokio::test]
async fn test_records_restored_own_key_accepts_undated_role() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let backup = writer.backup().await.unwrap();
    writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    let key = writer.record_key(&target).unwrap();
    let id = writer.app_id();
    let original = writer.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewed_cert(&s, "creator", &["sample-a"]);
    s.w.next_doc(|b| list_renewal(b, &original, &reduced, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|b| list_renewal(b, &original, &reduced, Some(until)));
    drop(writer);

    let fresh = Arc::new(MemoryStore::new());
    let env = || s.env_on(fresh.clone());
    let mut own = Box::pin(App::restore(
        env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    own.refresh_identity().await.unwrap();
    assert!(matches!(
        own.state.own_doc.standing(&id, &original.hash()),
        pubky_dispatch_core::records::Standing::RenewedClosed { .. }
    ));
    assert_eq!(own.app_id(), id);
    s.w.dispatch.lock().shared.hide_proofs = true;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(reduced.signed().clone());
    for reload in [false, true] {
        if reload {
            drop(own);
            own = App::load(env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        assert!(matches!(
            own.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(_)
        ));
        let accepted = own.shared_record(&key).await.unwrap().unwrap();
        assert!(!accepted.not_taken && !accepted.flagged);
        assert_eq!(ids(accepted.content.value()), ["original"]);
    }
    s.w.dispatch.lock().shared.hide_proofs = false;
    let RecordRead::Fresh(record) = own.read_record_fresh(&target).await.unwrap() else {
        panic!("the dated original should qualify");
    };
    assert_eq!(record.writer, id);
    assert_eq!(ids(record.content.value()), ["original"]);
}

/// When a writer renews the same signing key, both grants can hold the create scope.
/// The later listed grant cannot stand in for the one in force at the verified write.
#[tokio::test]
async fn test_records_split_role_keeps_the_grant_issued_by_the_original_write_time() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let first = writer.cert().clone();
    let mut reader = s.join("phone").await;
    reader.receive(None).await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();

    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(
        &s,
        "creator",
        &["sample-a", "sample-create", "sample-update"],
    );
    s.w.next_doc(|body| list_renewal(body, &first, &renewed, None));
    writer.receive(None).await.unwrap();
    assert_eq!(writer.cert().hash(), renewed.hash());
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    reader.receive(None).await.unwrap();

    let key = reader.record_key(&target).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    let written_at = held.written_at_ms.unwrap();
    assert!(first.issued_at() <= written_at && written_at < renewed.issued_at());
    assert_eq!(ids(held.content.value()), ["original"]);
    let evidence = reader.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *first.signed());
}

/// A scope family admits only its exact create role as well as its read and update roles.
#[test]
fn test_records_split_role_fixed_and_family_members_keep_the_create_scope() {
    let policy = Policy::new("sample-a", &["sample-update"])
        .with_create_scope("sample-a")
        .with_delete_scope("sample-a");
    let fixed = Collection::new("sample.items", policy.clone());
    assert!(fixed.admits(&policy));
    assert!(!fixed.admits(&Policy::new("sample-a", &["sample-update"])));
    let family = Collection::with_sub_scopes("sample.items", policy);
    let shop = family.sub_scope_policy("shop").unwrap();
    assert_eq!(shop.create_scope.as_deref(), Some("sample-a:shop"));
    assert_eq!(shop.delete_scope.as_deref(), Some("sample-a:shop"));
    assert!(family.admits(&shop));
    assert!(!family.admits(&shop.clone().with_delete_scope("sample-a")));
    assert!(!family.admits(&shop.clone().with_create_scope("sample-a")));
    let separate = Collection::with_sub_scopes(
        "sample.items",
        family.policy.clone().with_create_scope("sample-create"),
    );
    assert_eq!(
        separate
            .sub_scope_policy("shop")
            .unwrap()
            .create_scope
            .as_deref(),
        Some("sample-create")
    );

    let generations =
        Collection::with_permanent_generations("sample.items", "sample-a", &["sample-update"]);
    let member = generations.policy.clone().permanent(Some(2));
    assert!(generations.admits(&member));
    assert!(!generations.admits(&member.with_create_scope("sample-create")));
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
    creator
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    assert_eq!(
        ids(phone
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
    (s, creator, phone, target)
}

#[tokio::test]
async fn test_delete_scope_requires_the_writer_to_hold_the_delete_scope() {
    let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
    let sent = s.w.dispatch.applied().len();
    assert!(matches!(
        phone.record_op(&target, None, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), sent);
    creator.delete_record(&target, vec![]).await.unwrap();
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(record) if record.content == RecordContent::Deleted
    ));
}

#[tokio::test]
async fn test_delete_scope_reader_requires_the_grant_at_the_delete() {
    let (s, mut creator, mut phone, target) = Box::pin(delete_scoped_record()).await;
    let key = phone.record_key(&target).unwrap();
    let (_, deletion) = creator.record_op(&target, None, vec![]).await.unwrap();
    let first = creator.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewal_of(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &first, &reduced, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &first, &reduced, Some(until)))
            .unwrap();
    // The service still accepts the first certificate, past the published cutoff.
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    s.w.dispatch.app_op(&app_keys("creator"), deletion).unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: creator.app_id(),
            cert: reduced.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(reduced.signed().clone());
    phone.refresh_identity().await.unwrap();
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept { .. }
    ));
    assert_eq!(
        ids(phone
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
    let mut editor = join_scoped(&s, "editor", &["sample-a"]).await;
    editor.refresh_identity().await.unwrap();
    editor.read_record_fresh(&target).await.unwrap();
    assert_refused_version(&editor, &key).await;
    assert!(
        editor
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .any(|f| f.writer == creator.app_id())
    );
    editor
        .put_record(&target, &value(&["repair"]), vec![])
        .await
        .unwrap();
}

#[tokio::test]
async fn test_reader_retires_a_previously_dated_write_after_removal() {
    let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
    s.w.clock.advance_ms(HOUR);
    let key = writer
        .put_record(&target, &value(&["original", "update"]), vec![])
        .await
        .unwrap()
        .key;
    let read = reader.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(read, RecordRead::Fresh(r) if r.written_at_ms.is_some() && r.content.value().is_some())
    );
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(
        reader
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()
            .is_none()
    );
}

#[tokio::test]
async fn test_equal_write_exports_qualifying_certificate_and_clears_doubt() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut reader = s.join("phone").await;
    reader.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let replacement = renewal_of(&s, "creator", &["sample-a", "sample-create"]);
    let write = writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    let key = write.key;
    let at = write.written_at_ms.unwrap();
    assert_ne!(replacement.hash(), writer.cert().hash());
    assert!(replacement.valid_at(at));
    let mut answer = reader.client.record(&key).await.unwrap();
    let proof = answer.view.proof.take().unwrap();
    answer.view.cert = replacement.signed().clone();
    remove_with_closure(&s, &replacement, at, at);
    reader.refresh_identity().await.unwrap();
    read_record_answer(&mut reader, &target, &answer).await;
    let held = stored_record(&reader, &key).await;
    assert_eq!(held["doubtful"], true);
    assert_eq!(held["cert"], json!(replacement.signed()));
    answer.view.proof = Some(proof.clone());
    take_record_answer(&mut reader, &target, &answer).await;
    let evidence = reader.shared_evidence().await.unwrap();
    let op = evidence
        .ops
        .iter()
        .find(|r| r.op == answer.view.op)
        .unwrap();
    assert_eq!(op.proof.as_ref(), Some(&proof));
    assert_eq!(&op.cert, writer.cert().signed());
    assert!(!reader.shared_record(&key).await.unwrap().unwrap().doubtful);
}

#[tokio::test]
async fn test_reader_proved_refusal_retires_its_undated_value() {
    Box::pin(refuse_undated_value(false)).await;
}

#[tokio::test]
async fn test_own_write_settlement_retires_its_provisional_value() {
    Box::pin(refuse_undated_value(true)).await;
}

async fn refuse_undated_value(settle: bool) {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut writer = join_scoped(
        &s,
        "creator",
        &["sample-a", "sample-create", "sample-update"],
    )
    .await;
    let mut reader = s.join("phone").await;
    writer
        .put_record(&target, &value(&["original"]), vec![])
        .await
        .unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    let (_, update) = writer
        .record_op(&target, Some(&value(&["original", "update"])), vec![])
        .await
        .unwrap();
    let original = writer.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewal_of(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let open =
        s.w.signer
            .sign_next(|body| list_renewal(body, &original, &reduced, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &original, &reduced, Some(until)))
            .unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    s.w.dispatch.app_op(&app_keys("creator"), update).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    for app in [&mut writer, &mut reader] {
        assert!(
            matches!(app.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(r)
            if ids(r.content.value()) == ["original", "update"] && r.written_at_ms.is_none())
        );
    }
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: writer.app_id(),
            cert: reduced.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&open).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    reader.refresh_identity().await.unwrap();
    reader.refresh_own_apps().await.unwrap();
    let key = reader.record_key(&target).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        dispatch.shared.hide_proofs = false;
        dispatch.shared.records.get_mut(&key).unwrap().cert = Some(reduced.signed().clone());
    }
    writer.refresh_identity().await.unwrap();
    if settle {
        let held = s.w.dispatch.record(&key).unwrap();
        let op = SignedOp::peek(&held.op).unwrap();
        let proof =
            pubky_dispatch_core::chain::TransitionProof::peek(&held.proof.unwrap()).unwrap();
        let mut tx = writer.tx().unwrap();
        // Both grants are known at settlement: the closed one and the reduced one.
        writer.keep_cert(&reduced, &mut tx).unwrap();
        writer.cache_own_write(&op, &proof, &mut tx).await.unwrap();
        writer.commit(tx).await.unwrap();
        let refused = writer.shared_record(&key).await.unwrap().unwrap();
        assert!(refused.written_at_ms.is_some() && refused.content.value().is_none());
        return;
    }
    for app in [&mut writer, &mut reader] {
        s.w.dispatch.lock().shared.hide_proofs = false;
        let read = app.read_record_fresh(&target).await.unwrap();
        let refused = app.shared_record(&key).await.unwrap().unwrap();
        assert!(
            refused.written_at_ms.is_some() && refused.content.value().is_none(),
            "{read:?}"
        );
        assert_eq!(
            app.flagged_writes()
                .await
                .unwrap()
                .iter()
                .any(|f| f.writer == original.app_id()),
            app.app_id() != original.app_id()
        );
        s.w.dispatch.lock().shared.hide_proofs = true;
        app.read_record_fresh(&target).await.unwrap();
        let mut called = false;
        app.update_record(&target, vec![], |prior| {
            assert!(prior.is_none());
            called = true;
            None
        })
        .await
        .unwrap();
        assert!(called);
    }
}

#[tokio::test]
async fn test_records_prepared_delete_checks_the_current_grant_before_signing() {
    let (s, mut creator, _, target) = Box::pin(delete_scoped_record()).await;
    let entry = creator.record_op(&target, None, vec![]).await.unwrap();
    let first = creator.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let reduced = renewed_cert(&s, "creator", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &first, &reduced, None));
    creator.receive(None).await.unwrap();
    assert_eq!(creator.cert(), &reduced);

    let requests = s.log();
    assert!(matches!(
        creator.submit_batch(OpBatch::new().entry(entry)).await,
        Err(AppError::Refused(Refusal::Usage(reason))) if reason.contains("lacks authority")
    ));
    assert_eq!(s.log(), requests);
}

#[tokio::test]
async fn test_rule_reader_delete_callback_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    read_on(&mut reader).await;
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    creator.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
}

#[tokio::test]
async fn test_reopened_delete_without_acknowledgement_calls_owner_once() {
    use std::sync::atomic::Ordering::SeqCst;
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.delete_record(&target, vec![]).await.unwrap().key;
    let mut answer = reader.client.record(&key).await.unwrap();
    let proof = answer.view.proof.take();
    read_record_answer(&mut reader, &target, &answer).await;
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), 1);
    assert!(
        reader.state.deletion_receipts.is_empty()
            && reader.state.deletions.is_empty()
            && reader.state.put_backs.is_empty()
    );

    // The content was observed, and its undated application is now followed unnamed.
    let mut row = stored_record(&reader, &key).await;
    row["follow"] = json!({
        "version": {"version": row["version"], "authenticated": false, "expected": row["expected"]},
        "applied": row["applied"], "proof": null, "written_at_ms": null, "deleted": true, "named": false
    });
    let mut tx = reader.tx().unwrap();
    tx.put(&crate::app::records::record_key_of(&key), &row)
        .unwrap();
    reader.commit(tx).await.unwrap();
    answer.view.proof = proof;
    take_record_answer(&mut reader, &target, &answer).await;
    let reopened = stored_record(&reader, &key).await;
    assert!(reopened["follow"].is_null());
    assert_eq!(reopened["authenticated"], true);
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), 1);
}

#[tokio::test]
async fn test_rule_reader_delete_callback_dated_within() {
    for feed_first in [false, true] {
        let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
        read_on(&mut reader).await;
        s.protocol
            .observe_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        creator.delete_record(&target, vec![]).await.unwrap();
        let next = RecordTarget::new(target.collection.clone(), b"another key");
        creator
            .put_record(&next, &value(&["new"]), vec![])
            .await
            .unwrap();
        // With only the closed certificate granting delete, the undated view
        // follows the version. The earlier feed entry still owes the callback.
        let original = creator.cert().clone();
        s.w.clock.advance_ms(HOUR);
        let renewed = renewed_cert(&s, "creator", &["sample-a"]);
        s.w.next_doc(|body| list_renewal(body, &original, &renewed, None));
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &original, &renewed, Some(until)));
        reader.refresh_identity().await.unwrap();
        reader.refresh_own_apps().await.unwrap();
        if feed_first {
            read_on(&mut reader).await;
        }
        s.w.dispatch.lock().shared.hide_proofs = true;
        reader.read_record_fresh(&target).await.unwrap();
        assert_eq!(
            deletion_receipts(&reader).await.len(),
            usize::from(feed_first)
        );
        if !feed_first {
            let mut called = false;
            reader
                .update_record(&target, vec![], |v| {
                    assert_eq!(ids(v), ["original"]);
                    called = true;
                    None
                })
                .await
                .unwrap();
            assert!(called);
        }
        read_on(&mut reader).await;
        assert_eq!(deletion_receipts(&reader).await.len(), 1);
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_at_feed_date() {
    for after_cutoff in [false, true] {
        let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
        read_on(&mut reader).await;
        let original = creator.cert().clone();
        s.w.clock.advance_ms(HOUR);
        let reduced = renewal_of(&s, "creator", &["sample-c"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        let open =
            s.w.signer
                .sign_next(|b| list_renewal(b, &original, &reduced, None))
                .unwrap();
        let closed =
            s.w.signer
                .sign_next(|b| list_renewal(b, &original, &reduced, Some(until)))
                .unwrap();
        if after_cutoff {
            s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
        }
        let update = creator
            .put_record(&target, &value(&["original", "next"]), vec![])
            .await
            .unwrap();
        let other = RecordTarget::new(target.collection.clone(), b"newer");
        creator
            .put_record(&other, &value(&["live"]), vec![])
            .await
            .unwrap();
        s.w.dispatch.lock().shared.hide_proofs = true;
        assert!(
            matches!(reader.read_record_fresh(&target).await.unwrap(), RecordRead::Fresh(r)
            if ids(r.content.value()) == ["original", "next"] && r.written_at_ms.is_none())
        );
        s.w.dispatch
            .signer_op(OpKind::CertPut {
                target_app_id: creator.app_id(),
                cert: reduced.signed().clone(),
            })
            .unwrap();
        s.w.dispatch.deliver_identity(&open).unwrap();
        s.w.dispatch.deliver_identity(&closed).unwrap();
        // Grant the scope again after the feed write. The original grant can count
        // before its closure, and the listed grant cannot reach back before issuance.
        s.w.clock.advance_ms(HOUR);
        let later = renewed_cert(&s, "creator", &["sample-a", "sample-c"]);
        s.w.next_doc(|b| {
            b.apps
                .iter_mut()
                .find(|a| a.app_id == creator.app_id())
                .unwrap()
                .cert = later.hash();
            b.renewed.push(RenewedCert {
                app_id: creator.app_id(),
                cert: reduced.hash(),
                until: None,
            });
        });
        assert!(later.issued_at() > update.written_at_ms.unwrap());
        reader.refresh_identity().await.unwrap();
        // The reader holds every candidate, so no missing certificate calls for a reread.
        let mut tx = reader.tx().unwrap();
        reader.keep_cert(&reduced, &mut tx).unwrap();
        reader.keep_cert(&later, &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
        read_on(&mut reader).await;
        let record = reader.shared_record(&update.key).await.unwrap().unwrap();
        assert_eq!(record.written_at_ms, update.written_at_ms);
        assert_eq!(record.written_at_ms.unwrap() >= until, after_cutoff);
        let mut called = false;
        reader
            .update_record(&target, vec![], |v| {
                if after_cutoff {
                    assert!(v.is_none());
                } else {
                    assert_eq!(ids(v), ["original", "next"]);
                }
                called = true;
                None
            })
            .await
            .unwrap();
        assert!(called);
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_dated_outside_withdrawn_base_is_retired() {
    for conflict in [false, true] {
        let (s, mut reader, mut writer, target) = Box::pin(delete_scoped_record()).await;
        let key = reader.record_key(&target).unwrap();
        let trusted = reader.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(trusted.content.value()), ["original"]);
        writer
            .put_record(&target, &value(&["temporary"]), vec![])
            .await
            .unwrap();
        let provisional = writer.client.record(&key).await.unwrap().view;
        let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
        s.w.clock.advance_ms(HOUR);
        let later = renewal_of(&s, "phone", &["sample-a"]);
        lose_service(&s, 1);
        // This recovery lacks the trusted parent because the reader's upload was refused.
        s.w.dispatch.fail_next(Fault::Error {
            path: "recovery/upload".into(),
            code: ErrorCode::TooLarge,
            current: Value::Null,
        });
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        use crate::client::answers::{RecoveryUpload, UploadedOp};
        let mut upload = RecoveryUpload {
            lost_identity: Some(lost),
            records: vec![UploadedOp {
                op: provisional.op,
                cert: later.signed().clone(),
                proof: None,
            }],
            ..RecoveryUpload::default()
        };
        reader.client.recovery_upload(&upload, false).await.unwrap();
        let installed = reader.client.record(&key).await.unwrap().view.revision;
        reader.read_record_fresh(&target).await.unwrap();
        assert_eq!(
            reader.record_condition(&key).await.unwrap(),
            Condition::RecordCurrent {
                key,
                revision: installed,
                deleted: false,
            }
        );
        let write = reader
            .record_op(&target, Some(&value(&["edit"])), vec![])
            .await
            .unwrap();
        let batch = reader.sign_ops(vec![write], None).unwrap();
        upload.records.clear();
        upload.proofs.push(provisional.proof.unwrap());
        reader.client.recovery_upload(&upload, false).await.unwrap();
        if conflict {
            let key = reader.client.pinned_key().unwrap();
            let failure = reader
                .client
                .submit_proved_by(&batch, &key)
                .await
                .unwrap_err();
            let crate::error::ClientError::Dispatch {
                code: ErrorCode::Conflict,
                current,
                ..
            } = failure.error
            else {
                panic!("expected a zero-current conflict")
            };
            assert_eq!(current["record_version"]["version"], 0, "{current}");
            reader
                .note_record_conflict(&batch, &current, failure.head.as_deref())
                .await
                .unwrap();
        } else {
            assert!(matches!(
                reader.read_record_fresh(&target).await.unwrap(),
                RecordRead::Kept {
                    reason: KeptReason::NotFound,
                    ..
                }
            ));
        }
        let mut called = false;
        reader
            .update_record(&target, vec![], |v| {
                assert_eq!(v, trusted.content.value());
                called = true;
                None
            })
            .await
            .unwrap();
        assert!(called);
        reader
            .put_record(&target, &value(&["original", "restored"]), vec![])
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_rule_reader_automatic_update_promoted_upload_replaces_the_base() {
    use crate::app::records::{SeenMark, seen_key};
    use crate::client::answers::{RecoveryUpload, UploadedOp};

    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("promoted");
    let key = writer.record_key(&target).unwrap();
    writer
        .put_record(&target, &value(&["trusted", "earlier"]), vec![])
        .await
        .unwrap();
    let first = writer.client.record(&key).await.unwrap().view;
    writer
        .put_record(&target, &value(&["middle"]), vec![])
        .await
        .unwrap();
    writer
        .put_record(&target, &value(&["trusted"]), vec![])
        .await
        .unwrap();
    // The reader can upload the signed write after the loss, but lacks its receipt.
    s.w.dispatch.lock().shared.hide_proofs = true;
    let trusted = reader.read_record(&target).await.unwrap().unwrap();
    s.w.dispatch.lock().shared.hide_proofs = false;
    let seen = seen_key(&key);
    let mark = reader
        .reader()
        .get::<SeenMark>(&seen)
        .await
        .unwrap()
        .unwrap()
        .mark;
    assert_eq!(ids(Some(&mark)), ["trusted"]);

    let lost = s.w.dispatch.identity_doc().unwrap().signed().clone();
    lose_service(&s, 1);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    let mut upload = RecoveryUpload {
        lost_identity: Some(lost),
        records: vec![UploadedOp {
            op: first.op.clone(),
            cert: first.cert,
            proof: None,
        }],
        ..Default::default()
    };
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let prior = reader.client.record(&key).await.unwrap().view;
    assert!(prior.divergent);
    // The reader still builds on the last write it saw at the lost service.
    assert_eq!(
        signed_record_base(&mut reader, &target).await,
        trusted.version
    );

    upload.records.clear();
    upload.proofs.push(first.proof.unwrap());
    reader.client.recovery_upload(&upload, false).await.unwrap();
    let promoted = reader.client.record(&key).await.unwrap().view;
    assert_eq!(promoted.op, first.op);
    assert!(promoted.version < prior.version);
    assert_ne!(promoted.revision, prior.revision);
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(
        reader.shared_record(&key).await.unwrap().unwrap().content,
        trusted.content
    );
    assert_eq!(
        reader
            .reader()
            .get::<SeenMark>(&seen)
            .await
            .unwrap()
            .unwrap()
            .mark,
        mark
    );
    let next = reader
        .put_record(&target, &value(&["trusted", "next"]), vec![])
        .await
        .unwrap();
    let applied = reader.client.record(&next.key).await.unwrap().view;
    let signed = SignedOp::peek(&applied.op).unwrap();
    assert!(
        matches!(&signed.body().kind, OpKind::RecordPut(put) if put.expected_version == RecordVersion::new(promoted.generation, promoted.version))
    );
    assert!(
        signed
            .body()
            .conditions
            .contains(&Condition::RecordCurrent {
                key,
                revision: promoted.revision,
                deleted: false
            })
    );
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

async fn apply_renewal_with_unknown_save(s: &Setup, app: &mut App, spec: AppSpec) -> AppCert {
    let old = app.cert().clone();
    s.w.clock.advance_ms(1_000);
    let renewed = issue_cert(&s.w.alice, &app_keys("wallet"), &spec, s.w.clock.now_ms()).unwrap();
    let seq =
        s.w.dispatch
            .signer_op(OpKind::CertPut {
                target_app_id: app.app_id(),
                cert: renewed.signed().clone(),
            })
            .unwrap();
    s.w.next_doc(|body| list_renewal(body, &old, &renewed, None));
    app.refresh_identity().await.unwrap();
    app.fresh_service_time().await.unwrap();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::FailAfter(1)));
    app.env.store = StoreHandle::inline(store);
    let at = (app.cursor().generation, seq);
    assert!(matches!(
        app.take_listed_renewal(renewed.clone(), at).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));
    assert_eq!(app.cert(), &old);
    assert!(app.reload);
    renewed
}

#[tokio::test]
async fn test_renewal_reload_added_permission_allows_keep() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let spec = AppSpec::new(&["sample-a"]).with_permissions(&[Permission::ListsManage]);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;

    let peer = s.w.bob.public();
    app.keep_peer(&peer).await.unwrap();
    assert_eq!(app.cert(), &renewed);
    assert!(app.admits(&peer).await.unwrap());
}

#[tokio::test]
async fn test_renewal_reload_removed_permission_refuses_without_submission() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[Permission::ListsManage]).await;
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, AppSpec::new(&["sample-a"])).await;
    let requests = s.log();
    let peer = s.w.bob.public();
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    store.fail_scan(b"scope/", 0);
    app.env.store = StoreHandle::inline(store);

    assert!(matches!(
        app.keep_peer(&peer).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert!(app.reload);
    assert!(matches!(
        app.keep_peer(&peer).await,
        Err(AppError::Refused(Refusal::Usage(reason))) if reason.contains("lists.manage")
    ));
    assert_eq!(app.cert(), &renewed);
    assert_eq!(s.log(), requests);
    assert!(app.kept_batches().await.unwrap().is_empty());
}

async fn check_unowned_member_after_renewal(before: &[&str], after: &[&str], keep: bool) {
    let s = Setup::new();
    let mut app = join_scoped(&s, "wallet", before).await;
    s.w.clock.advance_ms(1_000);
    let notes = json!({ "pinned": 3 }).as_object().unwrap().clone();
    let held = AppRecord::verify(app.record(), &app.identity()).unwrap();
    let mut body = held.body().clone();
    body.updated_at = s.w.clock.now_ms();
    body.protocols.insert("notes".into(), notes.clone());
    let other = AppRecord::sign(&app_keys("wallet"), body).unwrap();
    s.w.dispatch
        .app_op(
            &app_keys("wallet"),
            OpKind::AppPut {
                record: other.signed().clone(),
            },
        )
        .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(app.record(), other.signed());

    let spec = AppSpec::new(after).with_permissions(&ALL_PERMISSIONS);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;
    app.ready_local().await.unwrap();
    let record = AppRecord::verify(app.record(), &app.identity()).unwrap();
    assert_eq!(record.cert(), &renewed);
    assert_eq!(
        record.body().protocol("notes"),
        keep.then_some(&notes),
        "{before:?} -> {after:?}"
    );
}

#[tokio::test]
async fn test_renewal_reload_scope_child_does_not_cover_root() {
    let root = &["sample-a"];
    let child = &["sample-a:kiosk"];
    check_unowned_member_after_renewal(root, child, false).await;
    check_unowned_member_after_renewal(child, root, true).await;
}

#[tokio::test]
async fn test_renewal_reload_scope_root_covers_all_children() {
    let children = &["sample-a:kiosk", "sample-a:till"];
    check_unowned_member_after_renewal(children, &["sample-a"], true).await;
    check_unowned_member_after_renewal(children, &["sample-a:kiosk"], false).await;
}

#[tokio::test]
async fn test_receive_feed_outage_allows_read_only_calls() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    assert!(app.finish_display_read(&receipt).await.unwrap());
    s.router.limit_feeds(0);

    for _ in 0..2 {
        assert!(matches!(
            app.receive(None).await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
        assert!(app.reload);
        let requests = s.log();
        app.sign_message(s.note("draft")).unwrap();
        assert!(matches!(
            app.display_preview(&receipt).await,
            Err(AppError::Refused(Refusal::NotNow(reason))) if reason == "the display read is no longer pending"
        ));
        assert_eq!(s.log(), requests);
        assert!(matches!(
            app.peek().await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
    }
}

/// Stop at the key read a bundle on the page calls for, before the page is saved
/// (spec 3.5, 8.2). The request still goes to the service that got it.
fn read_to_keys<'a>(
    s: &Setup,
    app: &'a mut App,
) -> crate::transport::BoxFuture<'a, Result<crate::app::ReceiveReport, AppError>> {
    use crate::transport::{BoxFuture, Request, Response};
    use futures_util::FutureExt;

    struct PauseAtKeys(Arc<ScriptedDispatch>);

    impl Transport for PauseAtKeys {
        fn send(&self, request: Request) -> BoxFuture<'_, Result<Response, TransportError>> {
            Box::pin(async move {
                if request.path_and_query.ends_with("/keys") {
                    tokio::task::yield_now().await;
                }
                self.0.handle(&request)
            })
        }
    }

    store_parts_for(s, app.cert());
    s.router
        .add(ORIGIN, Arc::new(PauseAtKeys(s.w.dispatch.clone())));
    let mut read = Box::pin(app.receive(None));
    assert!(read.as_mut().now_or_never().is_none());
    assert!(s.log().last().unwrap().ends_with("/keys"));
    s.router.add_dispatch(ORIGIN, &s.w.dispatch);
    read
}

async fn receive_across_change(superseded: bool) {
    use super::feed_wait::received;
    use crate::app::state::{Cursor, key};
    use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

    let s = Setup::new();
    let phone = s.join("phone").await;
    let mut app = s.join("tablet").await;
    app.receive(None).await.unwrap();
    let saved = app.cursor();
    let (seq, message) = super::flows::notice(&s.w, &phone, app.app_id(), "first");
    let key = format!("notes/{}", message.msg_id);
    let reader = app.reader();
    let read = read_to_keys(&s, &mut app);
    assert_eq!(s.protocol.sample.received.lock().unwrap()[0].0, seq);
    let cursor: Cursor = reader.get(key::CURSOR).await.unwrap().unwrap();
    assert_eq!(cursor.seq, saved.seq);
    let report = if superseded {
        // A later head sends the app to the published document (wire 7.1).
        change_the_key_in_place(&s);
        s.w.dispatch.lock().tip.generation = 2;
        let report = read.await.unwrap();
        assert_eq!(report.cursor.generation, 2);
        report
    } else {
        let notice = RecoveryNotice {
            generation: 1,
            reason: NoticeReason::Behind,
            permanent: false,
        };
        s.w.dispatch.fail_next(Fault::Error {
            path: "/keys".into(),
            code: ErrorCode::RecoveryRequired,
            current: notice.to_current(),
        });
        let stopped = read.await.unwrap();
        assert!(stopped.stopped);
        assert_eq!(stopped.cursor, saved);
        assert!(app.recovery_required().is_some());
        assert!(received(&stopped.events).is_empty());
        assert_eq!(
            app.protocol_get("sample", key.as_bytes()).await.unwrap(),
            None
        );
        app.receive(None).await.unwrap()
    };
    assert_eq!(received(&report.events), [seq]);
    assert_eq!(
        app.protocol_get("sample", key.as_bytes()).await.unwrap(),
        Some(b"first".to_vec())
    );
    assert!(received(&app.receive(None).await.unwrap().events).is_empty());
}

#[tokio::test]
async fn test_receive_recovery_notice_keeps_the_unsaved_entry() {
    receive_across_change(false).await;
}

#[tokio::test]
async fn test_receive_superseded_generation_keeps_the_unsaved_entry() {
    receive_across_change(true).await;
}

#[tokio::test]
async fn test_receive_transport_failure_allows_pending_display_preview() {
    use super::moves::{freeze_for, next_key};

    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    // The move's upload uses the next provider. The display read reserves the current one.
    s.w.dispatch
        .freeze(&freeze_for(&s.w, &next_key(), 2))
        .unwrap();
    assert!(matches!(
        app.check_for_move().await,
        Err(AppError::Transport(TransportError::Connect(_)))
    ));
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    s.router.remove(ORIGIN);

    for _ in 0..2 {
        assert!(matches!(
            app.receive(None).await,
            Err(AppError::Transport(TransportError::Connect(_)))
        ));
        let requests = s.log();
        assert!(app.display_preview(&receipt).await.unwrap().chain_verified);
        assert_eq!(s.log(), requests);
    }
}

#[tokio::test]
async fn test_renewal_reload_readers_wait_for_local_state() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let read = app.begin_display_read().await.unwrap();
    let response = s.env().transport.send(read.request()).await.unwrap();
    let receipt = read.receipt(Some(response), s.w.clock.now_ms());
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::FailAfter(1)));
    app.env.store = StoreHandle::inline(store.clone());
    assert!(matches!(
        app.set_multi_device(true).await,
        Err(AppError::Store(crate::error::StoreError::Unknown))
    ));

    let requests = s.log();
    let refused = app.sign_message(s.note("hello")).unwrap_err();
    assert!(matches!(refused, AppError::Refused(Refusal::NotNow(_))));
    assert_eq!(app.peek().await.unwrap_err(), refused);
    assert_eq!(app.display_preview(&receipt).await.unwrap_err(), refused);
    store.fail_scan(b"scope/", 0);
    assert!(matches!(
        app.set_multi_device(false).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(app.sign_message(s.note("hello")).unwrap_err(), refused);
    assert_eq!(s.log(), requests);
    app.set_multi_device(false).await.unwrap();
    assert!(app.display_preview(&receipt).await.unwrap().chain_verified);
    assert!(app.finish_display_read(&receipt).await.unwrap());
    assert!(app.sign_message(s.note("hello")).is_ok());
    assert!(app.peek().await.is_ok());
}

#[tokio::test]
async fn test_renewal_reload_collection_requires_current_read_scope() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let report = app.receive(None).await.unwrap();
    assert!(
        app.current_collection(&items(), &report)
            .await
            .unwrap()
            .is_some()
    );
    let spec = AppSpec::new(&["sample-c"]).with_permissions(&ALL_PERMISSIONS);
    let renewed = apply_renewal_with_unknown_save(&s, &mut app, spec).await;

    assert!(
        app.current_collection(&items(), &report)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(app.cert(), &renewed);
}

#[tokio::test]
async fn test_renewal_reload_record_op_seals_with_added_scope() {
    let s = Setup::new();
    let mut app = s.join_with("wallet", &[]).await;
    let target = RecordTarget::new(
        Collection::new("sample.items", Policy::new("sample-a", &["sample-b"])),
        b"entry",
    );
    let content = value(&["one"]);
    assert!(matches!(
        app.record_op(&target, Some(&content), vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    let renewed =
        apply_renewal_with_unknown_save(&s, &mut app, AppSpec::new(&["sample-a", "sample-b"]))
            .await;

    let (_, op) = app
        .record_op(&target, Some(&content), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(put) = op else {
        panic!("expected a record write")
    };
    assert_eq!(app.cert(), &renewed);
    let opened = put
        .value_sealed
        .open_with(&app.state.scope_keys, &app.identity(), &put.key)
        .unwrap();
    assert_eq!(
        opened,
        pubky_dispatch_core::sealed::RecordValue::Json(content)
    );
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

/// The scripted Dispatch keeps, with a record, the certificate it checked the write against,
/// and serves it in the record's views, by key and in a list, after a reduction that the
/// writer has followed (Dispatch wire 7.4.9).
#[tokio::test]
async fn test_scripted_record_view_keeps_the_certificate_the_write_was_checked_against() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(
        s.w.dispatch.app(&wallet.app_id()).cert.map(|c| c.hash()),
        Some(renewed.hash())
    );
    let view = phone.client.record(&key).await.unwrap().view;
    assert_eq!(view.cert, *earlier.signed());
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let page = phone.client.records(&id, None, None).await.unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].cert, *earlier.signed());
}

/// A reduction (Dispatch wire 3.8 "Reductions"): the wallet's renewed certificate lacks the
/// collection's scope, and the earlier one closes at once. A record view carries the
/// certificate the write was checked against (Dispatch wire 7.4.9), and the write, dated
/// before `until`, is judged with it (Dispatch wire 6.2 "Accepting a write" step 4): the
/// phone, which held the record and has since kept the renewed certificate, takes it again,
/// and so does a tablet that joins afterwards.
#[tokio::test]
async fn test_records_write_before_a_reduction_is_kept_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.flagged);

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The Dispatch keeps the certificate it checked the write against.
    let at_dispatch = s.w.dispatch.record(&key).unwrap();
    assert_eq!(at_dispatch.cert.as_ref(), Some(earlier.signed()));

    // (a) The phone keeps the renewed certificate from the wallet's record in its feed, and
    // reads the record again.
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let again = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!again.flagged);
    assert_eq!(again, held);

    // (b) A tablet that joins after the renewal lists the collection and reads the record.
    s.w.clock.advance_ms(HOUR);
    let mut tablet = s.join("tablet").await;
    assert_eq!(tablet.list_collection(&items()).await.unwrap().records, 1);
    let listed = tablet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(listed.content.value()), vec!["a"]);
    assert!(!listed.flagged);
    let read = tablet.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), vec!["a"]);
    let events = tablet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(tablet.flagged_writes().await.unwrap().is_empty());
    // The write is kept with the certificate it was made under, as its evidence.
    let evidence = tablet.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *earlier.signed());
}

/// The failure path: a write under the earlier certificate dated after its `until`. It
/// models a faulty ordering, which an honest Dispatch refuses: the signer publishes the
/// closed renewal before the Dispatch takes it, so the Dispatch still checks the wallet against
/// the earlier certificate and takes a write ten minutes past the cutoff. A compliant
/// Dispatch checks the wallet against the renewed certificate from the renewing delivery on
/// (Dispatch wire 3.8), so no write under the earlier one is dated past `until`. Once the
/// wallet published its record with the renewed certificate, which lacks the write scope,
/// every reader flags it (Dispatch wire 6.2 "Accepting a write" step 4), from the feed and
/// from the record view alike: the phone, and a tablet that joins afterwards.
#[tokio::test]
async fn test_records_write_after_a_reduction_closed_is_flagged_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["late"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    assert_eq!(
        s.w.dispatch.record(&key).unwrap().cert.as_ref(),
        Some(earlier.signed())
    );
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    // The phone, from its feed (no record view), then from the record view.
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    // The feed judges it with the certificate in force at its time, the renewed one, which
    // holds no write scope (step 5); the view with its `cert`, the earlier one (step 4).
    let report = phone.receive(None).await.unwrap();
    let from_feed = flagged_rules(&report.events);
    assert!(
        from_feed.iter().any(|rule| rule.contains("step 5")),
        "{from_feed:?}"
    );
    assert_refused_version(&phone, &key).await;
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("step 4")),
        "{from_view:?}"
    );
    assert_refused_version(&phone, &key).await;

    // A tablet that joins afterwards, from the list, then from the record view.
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(
        from_list.iter().any(|rule| rule.contains("step 4")),
        "{from_list:?}"
    );
    tablet.read_record(&target).await.unwrap();
    assert_refused_version(&tablet, &key).await;
    let from_view = flagged_rules(&tablet.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("step 4")),
        "{from_view:?}"
    );
}

/// A write read from the feed carries no certificate: the reader takes the one in force at
/// the write's time. The phone was away through a reduction, and knows both of the wallet's
/// certificates from its directory when it reads its feed: the write, dated before the
/// earlier certificate's `until`, is judged with it (Dispatch wire 6.2 "Accepting a write"
/// step 4) and taken.
#[tokio::test]
async fn test_records_feed_write_before_a_reduction_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let events = report.events;
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
}

/// Of the certificates in force at a feed write's time that hold a write scope, the reader
/// takes the one in the best standing now, and keeps it with the write as its evidence: a
/// renewal that only adds a scope, still open, leaves both counting, and the listed one is
/// kept, which still authorizes the write when nothing dates it, as after an upload.
#[tokio::test]
async fn test_records_feed_write_keeps_the_best_standing_certificate_in_force() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let evidence = phone.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert_eq!(evidence.ops[0].cert, *renewed.signed());
}

/// A certificate expired at a feed write's time isn't in force then: the wallet's
/// certificate expired, the signer renewed it, and the wallet writes under the renewed one
/// while the earlier is still in `renewed` with `until` `null`. The reader judges the write
/// with the renewed certificate (Dispatch wire 6.2 "Accepting a write" step 4) and takes it.
#[tokio::test]
async fn test_records_feed_write_after_an_expiry_renewal_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let earlier = wallet.cert().clone();
    s.w.clock.set_ms(earlier.expires_at() - HOUR);
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.set_ms(earlier.expires_at() + 1);
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A closed renewal's earlier certificate isn't in force after its `until`: the wallet
/// writes under its renewed certificate once the renewal closed, a scope both hold, and the
/// reader judges the write with the renewed one (Dispatch wire 6.2 "Accepting a write" step 4)
/// and takes it.
#[tokio::test]
async fn test_records_feed_write_after_a_renewal_closed_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.clock.advance_ms(HOUR);
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A write from the feed under a scope a renewal added, made while the earlier certificate
/// still counts: of the certificates in force at the write's time, the reader takes one
/// that holds a write scope (Dispatch wire 6.2 "Accepting a write" steps 4 and 5).
#[tokio::test]
async fn test_records_feed_write_under_a_scope_a_renewal_added_is_taken() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let events = report.events;
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A renewal that adds a collection's read scope owes a listing: the writes there before it
/// showed as stubs in the app's feed, so only the next read's listing brings them (Dispatch
/// spec 8.3, Dispatch wire 7.4.9).
#[tokio::test]
async fn test_records_renewal_adding_a_read_scope_lists_the_collection() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The renewal's part came before the document that lists it, and was skipped: the
    // signer stores the renewed certificate's keys again.
    store_parts_for(&s, &renewed);
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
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

/// A renewal that adds a sub-scope to a family the app already read part of owes a
/// listing: the records under the new sub-scope were stubs in its feed.
#[tokio::test]
async fn test_records_renewal_adding_a_sub_scope_lists_its_records() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let target = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    // The key bundle came before the document listing the renewal and was skipped. The
    // cursor move that is due waits, so it is still there for the next read.
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)]);
    wallet.receive(None).await.unwrap();
    assert!(s.w.dispatch.app(&me).full_requested.is_none());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![], "read and passed");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// After a renewal taken whose key bundle isn't read yet, no write and no cursor move alone
/// passes that bundle, also when the fetch of it fails: the service would drop it (Dispatch
/// wire 6.2 `cursor.set`).
#[tokio::test]
async fn test_app_cursor_waits_for_the_key_bundle_of_a_renewal_taken() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let me = wallet.app_id();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/keys".into(),
        after: 0,
    });
    assert!(wallet.receive(None).await.is_err());

    let held = wallet.state.cursor;
    assert!(held.deferred_since_ms.is_some() && held.seq > held.at_service);
    let target = RecordTarget::new(family.sub_scope("kiosk").unwrap(), b"k1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)], "a write");
    wallet.flush_cursor().await.unwrap();
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![(1, 1)], "the move alone");

    wallet.receive(None).await.unwrap();
    assert!(wallet.scope_key(1, "sample-a:till").is_some());
    assert!(s.w.dispatch.app(&me).full_requested.is_none());
    assert_eq!(s.w.dispatch.bundles_of(&me), vec![], "read and passed");
}

/// The signer takes a scope away, which leaves a certificate the app refuses, and gives it
/// back: the app takes the key bundle stored with the second renewal, though it asked for a
/// full one before it could, and needs nothing further from the signer (Dispatch spec 3.2,
/// wire 3.5 "Reading").
#[tokio::test]
async fn test_app_scopes_given_back_after_a_refused_renewal_bring_their_keys() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let earlier = wallet.cert().clone();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(1_000);
    // No registered protocol owns `news`.
    let refused = renewed_cert(&s, "wallet", &["news"]);
    s.w.next_doc(|body| {
        body.data_epoch = 2;
        list_renewal(body, &earlier, &refused, None);
    });
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    assert_eq!(wallet.cert().hash(), earlier.hash());
    assert!(wallet.state.bundle.full_requested_ms.is_some());

    s.w.clock.advance_ms(1_000);
    let back = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &back, None));
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), back.hash());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::FullBundleRequested)),
        "{:?}",
        report.events
    );
    assert_eq!(wallet.keys_through(), 1);
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.keys_through(), 2);
    assert!(wallet.scope_key(2, "sample-a").is_some());
}

/// A renewal that adds no read scope of a collection owes no listing.
#[tokio::test]
async fn test_records_renewal_adding_no_read_scope_lists_nothing() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    wallet.receive(None).await.unwrap();
    let listings = s.w.dispatch.lock().shared.listings;

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.lock().shared.listings, listings);
}

/// A feed write under a certificate the reader never held: the phone joined after the
/// wallet and kept none of its certificates, the wallet wrote while the phone was away, and
/// a reduction dropped the record's scope. The newest `identity.json` names the earlier
/// certificate as in force at the write's time, so the phone reads the record's view and
/// judges the write with its `cert` (Dispatch wire 6.2 "Accepting a write" step 1, 7.4.9),
/// and takes it, as a reader that kept that certificate does.
#[tokio::test]
async fn test_records_feed_write_under_a_certificate_never_held_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let evidence = phone.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops[0].cert, *earlier.signed());
}

/// A feed write under a certificate the reader never held, whose view the Dispatch shows with
/// the renewed certificate, which lacks the write scope, as a faulty Dispatch would. The write
/// names no certificate, so the view's `cert` is only the Dispatch's pick, and the earlier
/// certificate the reader lacks was in force at the write: the write is neither taken nor
/// flagged (Dispatch wire 6.2 "Accepting a write" steps 1 and 5).
#[tokio::test]
async fn test_records_feed_write_whose_view_lacks_the_write_scope_names_no_app() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(renewed.signed().clone());

    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(rules.is_empty(), "{rules:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    let path = format!("/records/{}", pubky_dispatch_core::enc::b64(&key));
    assert!(
        s.log()[before..]
            .iter()
            .any(|line| line.starts_with("GET ") && line.ends_with(&path)),
        "{:?}",
        &s.log()[before..]
    );
}

/// A write nothing dates, read from a view whose `cert` isn't the writer's: of the
/// writer's certificates that count without a time (listed, or renewed with `until`
/// `null`), the reader takes one that holds a write scope (Dispatch wire 6.2 "Accepting a
/// write" steps 1, 4 and 5). The renewal drops the scope and is still open.
#[tokio::test]
async fn test_records_undated_write_is_judged_with_a_certificate_holding_a_write_scope() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();

    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    {
        let mut inner = s.w.dispatch.lock();
        inner.shared.records.get_mut(&key).unwrap().cert = Some(phone.cert().signed().clone());
        inner.shared.hide_proofs = true;
    }
    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// The wallet's record writes, after a reduction that dropped their scope and closed the
/// earlier certificate at once: `count` records written under the earlier certificate, a
/// day before the renewal, whose keys it returns. The phone joined before the writes and
/// keeps none of the wallet's certificates.
async fn writes_before_a_reduction(s: &Setup, count: usize) -> (App, App, Vec<[u8; 32]>, AppCert) {
    let mut wallet = join_scoped(s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive_known(None).await.unwrap();
    let mut keys = Vec::new();
    for n in 0..count {
        let target = s.target(&format!("n{n}"));
        wallet
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        keys.push(wallet.record_key(&target).unwrap());
    }
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (wallet, phone, keys, renewed)
}

/// The `GET /records/{key}` requests in `log`.
fn record_reads(log: &[String]) -> Vec<String> {
    log.iter()
        .filter(|line| line.starts_with("GET ") && line.contains("/records/"))
        .cloned()
        .collect()
}

/// Feed writes under one certificate the reader never held: the first write's view gives
/// the certificate, kept with that write in the page, and it serves the page's other writes
/// without reading their views (Dispatch wire 6.2 "Accepting a write" step 1).
#[tokio::test]
async fn test_records_feed_writes_under_one_unheld_certificate_read_one_view() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 5).await;
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    for key in &keys {
        assert!(phone.shared_record(key).await.unwrap().is_some());
    }
    let reads = record_reads(&s.log()[before..]);
    assert_eq!(reads.len(), 1, "{reads:?}");
}

/// A view read that fails, for a feed write under a certificate the reader never held,
/// fails the read: nothing is committed and the cursor stays, so the next read judges the
/// write again.
#[tokio::test]
async fn test_records_failed_view_read_for_a_feed_write_fails_the_read() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let cursor = phone.cursor();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/records/".into(),
        after: 0,
    });
    assert!(phone.receive(None).await.is_err());
    assert_eq!(phone.cursor(), cursor);
    assert!(phone.shared_record(&keys[0]).await.unwrap().is_none());
    let stored_chain = crate::app::chain::ChainView::load(&phone.reader())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(phone.backup().await.unwrap().chain, stored_chain.export().0);
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert!(phone.shared_record(&keys[0]).await.unwrap().is_some());
}

/// Feed writes whose views carry a certificate without the write scope, as a faulty Dispatch
/// shows them: a write left untaken keeps no certificate, so each write's view is read, and
/// none is flagged (Dispatch wire 6.2 "Accepting a write" steps 1 and 5).
#[tokio::test]
async fn test_records_feed_writes_whose_views_lack_the_write_scope_each_name_no_app() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, renewed) = writes_before_a_reduction(&s, 3).await;
    for key in &keys {
        s.w.dispatch
            .lock()
            .shared
            .records
            .get_mut(key)
            .unwrap()
            .cert = Some(renewed.signed().clone());
    }
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    assert_eq!(record_reads(&s.log()[before..]).len(), 3);
}

/// A feed write under a certificate the reader never held, whose view the Dispatch answers
/// `404` for, as for a record it forgot: no view decides, so the write is neither taken nor
/// flagged, and the cursor moves past it; a later read of the record takes it.
#[tokio::test]
async fn test_records_feed_write_whose_view_is_gone_is_left_unjudged() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let key = keys[0];
    let cursor = phone.cursor();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.cursor().seq > cursor.seq);
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    phone.read_record(&s.target("n0")).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

/// A feed write judged by its record's view keeps what the feed gave it: the view of the
/// same operation, shown without its proof, is dated and versioned by the verified stub of
/// the feed (Dispatch wire 6.2 "Accepting a write" steps 2 and 6). The write, dated before the
/// earlier certificate's `until`, is taken with an authenticated version.
#[tokio::test]
async fn test_records_feed_write_judged_by_a_proofless_view_keeps_its_stub() {
    let s = Setup::new();
    let (_wallet, mut phone, keys, _) = writes_before_a_reduction(&s, 1).await;
    let key = keys[0];
    let written = s.w.dispatch.record(&key).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(held.authenticated);
    assert!(!held.doubtful);
    assert_eq!(held.version, written.state.version);
}

/// The failure path of the same: a removed writer's write after its `distrust_from`, taken
/// by a faulty Dispatch that shows the record's view without its proof. The feed's stub dates
/// the write after the cutoff, so the reader that never held the writer's certificate flags
/// it, as one that held it does, instead of holding it as doubtful (Dispatch wire 6.2
/// "Accepting a write" step 4).
#[tokio::test]
async fn test_records_proofless_view_of_a_removed_writers_late_feed_write_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.receive(None).await.unwrap();
    tablet.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from,
                })
            })
            .unwrap();
    s.w.clock.advance_ms(HOUR);
    let late = s.target("late");
    wallet
        .put_record(&late, &value(&["l"]), vec![])
        .await
        .unwrap();
    s.w.dispatch.deliver_identity(&doc).unwrap();
    let key = phone.record_key(&late).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;

    tablet.refresh_identity().await.unwrap();
    let report = tablet.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );
    assert_refused_version(&tablet, &key).await;
    phone.refresh_identity().await.unwrap();
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );
    assert_refused_version(&phone, &key).await;
}

/// A feed write whose record's view shows another, later write of the record: the view's
/// write is judged with the view's own evidence, and the feed write isn't judged at all, so
/// the feed's stub, which names the other operation, dates nothing of it (Dispatch wire 6.2
/// "Accepting a write" step 2). The Dispatch shows the earlier write in the feed while its
/// view already serves the later one.
#[tokio::test]
async fn test_records_feed_write_whose_view_is_of_a_later_write_judges_only_that_write() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    let first = s.w.dispatch.record(&key).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let later = s.w.dispatch.record(&key).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    {
        let mut shown = later.clone();
        shown.seq = first.seq;
        s.w.dispatch.lock().shared.records.insert(key, shown);
    }
    let report = phone.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|event| matches!(event, AppEvent::Alarm(_))),
        "{:?}",
        report.events
    );
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert_eq!(held.version, later.state.version);
    assert!(held.authenticated);
}

/// A feed write the reader holds every named certificate for reads no view: the wallet's
/// write after a reduction closed, under the dropped scope, which the phone, holding both
/// certificates, flags from its feed at step 5 (Dispatch wire 6.2 "Accepting a write"). The
/// signer publishes the renewal before the Dispatch takes it, a faulty ordering an honest
/// Dispatch refuses, as in the failure path above.
#[tokio::test]
async fn test_records_feed_write_under_held_certificates_reads_no_view() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["late"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let before = s.log().len();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert!(
        rules.iter().any(|rule| rule.contains("step 5")),
        "{rules:?}"
    );
    assert_refused_version(&phone, &key).await;
    assert!(record_reads(&s.log()[before..]).is_empty());
}

/// A removed writer's write, dated before its `distrust_from`, read from the feed by a
/// reader that never held its certificate: the directory lists only current apps, so it
/// gives none, and the record's view decides (Dispatch wire 6.2 "Accepting a write" steps 1
/// and 4). The reader takes the write, as one that held the certificate does from the same
/// feed and one that joins afterwards does from the list.
#[tokio::test]
async fn test_records_feed_write_by_a_removed_writer_never_held_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.receive(None).await.unwrap();
    tablet.refresh_own_apps().await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(HOUR);
    let me = wallet.app_id();
    let distrust_from = s.w.clock.now_ms();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != me);
        body.removed.push(RemovedApp {
            app_id: me,
            distrust_from,
        })
    });

    let report = tablet.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert!(tablet.shared_record(&key).await.unwrap().is_some());
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let mut laptop = s.join("laptop").await;
    laptop.list_collection(&items()).await.unwrap();
    assert!(laptop.shared_record(&key).await.unwrap().is_some());
}

/// A feed write by a writer whose certificate the reader never held, while the directory
/// read fails: the record's view decides, so the write isn't passed with the cursor
/// unjudged (Dispatch wire 6.2 "Accepting a write" step 1).
#[tokio::test]
async fn test_records_feed_write_while_the_directory_fails_is_judged_by_its_view() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A removed writer's writes: one before `distrust_from` is taken and one after is flagged
/// (Dispatch wire 6.2 "Accepting a write" step 4), by a reader from its feed, again from the
/// views, and by a reader that joins after the removal from the list. The signer publishes
/// the removal before the Dispatch takes it, so the Dispatch takes the later write.
#[tokio::test]
async fn test_records_removed_writer_is_judged_by_distrust_from_by_every_reader() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    let early = s.target("early");
    wallet
        .put_record(&early, &value(&["e"]), vec![])
        .await
        .unwrap();
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from,
                })
            })
            .unwrap();
    s.w.clock.advance_ms(HOUR);
    let late = s.target("late");
    wallet
        .put_record(&late, &value(&["l"]), vec![])
        .await
        .unwrap();
    s.w.dispatch.deliver_identity(&doc).unwrap();
    let early_key = phone.record_key(&early).unwrap();
    let late_key = phone.record_key(&late).unwrap();

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    let rules = flagged_rules(&report.events);
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert!(rules[0].contains("distrust"), "{rules:?}");
    let held = phone.shared_record(&early_key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["e"]);
    assert_refused_version(&phone, &late_key).await;
    phone.read_record(&early).await.unwrap();
    assert!(flagged_rules(&phone.take_events()).is_empty());
    phone.read_record(&late).await.unwrap();
    let rules = flagged_rules(&phone.take_events());
    assert!(
        rules.iter().any(|rule| rule.contains("distrust")),
        "{rules:?}"
    );

    let mut tablet = s.join("tablet").await;
    assert_eq!(tablet.list_collection(&items()).await.unwrap().records, 2);
    let rules = flagged_rules(&tablet.take_events());
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert!(rules[0].contains("distrust"), "{rules:?}");
    assert!(tablet.shared_record(&early_key).await.unwrap().is_some());
    assert_refused_version(&tablet, &late_key).await;
}

/// An own write at a uniform policy is still subject to the removed certificate's
/// cutoffs. Another held certificate can meet them (Dispatch wire 6.2 step 4).
#[tokio::test]
async fn test_records_own_removed_write_selects_a_certificate_within_its_cutoffs() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("own");
    let cert = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let until = s.w.clock.now_ms();
    let other = renewal_of(&s, "wallet", &["sample-c"]);
    let mut tx = wallet.tx().unwrap();
    wallet.keep_cert(&other, &mut tx).unwrap();
    wallet.commit(tx).await.unwrap();
    let key = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let answer = wallet.client.record(&key).await.unwrap();
    s.w.next_doc(|body| {
        body.apps.retain(|a| a.app_id != cert.app_id());
        body.removed.push(RemovedApp {
            app_id: cert.app_id(),
            distrust_from: until + 1,
        });
        body.renewed.push(RenewedCert {
            app_id: cert.app_id(),
            cert: cert.hash(),
            until: Some(until),
        });
    });
    wallet.refresh_identity().await.unwrap();
    read_record_answer(&mut wallet, &target, &answer).await;
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    assert!(!held.doubtful);
    assert_eq!(
        stored_record(&wallet, &key).await["cert"],
        json!(other.signed())
    );
}

/// The feed dates each write with its original stub. A second reader has only the
/// record view and its proof (Dispatch wire 6.2 step 4).
#[tokio::test]
async fn test_records_removed_writer_proof_and_stub_apply_both_cutoffs() {
    for (closed, backdated) in [(true, false), (false, false), (true, true)] {
        Box::pin(read_removed_writes(closed, backdated)).await;
    }
}

/// A kept closed entry narrows only a dated write: with nothing dating it, a removed
/// writer's write under that certificate stays doubtful, and a proof clears the doubt
/// (Dispatch spec 10.3, wire 6.2 step 4).
#[tokio::test]
async fn test_records_removed_writer_undated_write_with_a_kept_closure_is_doubtful() {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("tablet").await;
    let until = s.w.clock.now_ms() + HOUR;
    let target = s.target("undated");
    let key = writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    let app_id = writer.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from: until + HOUR,
        });
        body.renewed.push(RenewedCert {
            app_id,
            cert: writer.cert().hash(),
            until: Some(until),
        });
    });
    reader.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(held.doubtful);
    assert_eq!(ids(held.content.value()), ["a"]);
    s.w.dispatch.lock().shared.hide_proofs = false;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(!held.doubtful);
    assert_eq!(ids(held.content.value()), ["a"]);
}

async fn read_removed_writes(closed: bool, backdated: bool) {
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut feed = s.join("phone").await;
    let mut views = s.join("tablet").await;
    feed.receive_known(None).await.unwrap();
    feed.refresh_own_apps().await.unwrap();
    let until = s.w.clock.now_ms() + HOUR;
    let distrust_from = if backdated {
        until - HOUR / 2
    } else {
        until + HOUR
    };
    let mut cases = [
        ("before", until - 1, !backdated),
        ("closed", until, !closed && !backdated),
        (
            "between",
            until.midpoint(distrust_from),
            !backdated && !closed,
        ),
        ("removed", distrust_from, !closed || backdated),
        ("after", distrust_from + 1, false),
    ];
    cases.sort_by_key(|&(_, at, _)| at);
    for (name, at, _) in cases {
        s.w.clock.set_ms(at);
        let put = writer
            .put_record(&s.target(name), &value(&["a"]), vec![])
            .await
            .unwrap();
        assert_eq!(put.written_at_ms, Some(at));
    }
    let app_id = writer.app_id();
    s.w.next_doc(|body| {
        body.apps.retain(|app| app.app_id != app_id);
        body.removed.push(RemovedApp {
            app_id,
            distrust_from,
        });
        if closed {
            body.renewed.push(RenewedCert {
                app_id,
                cert: writer.cert().hash(),
                until: Some(until),
            });
        }
    });
    feed.refresh_identity().await.unwrap();
    views.refresh_identity().await.unwrap();
    feed.receive_known(None).await.unwrap();
    for (name, at, counts) in cases {
        let target = s.target(name);
        let key = writer.record_key(&target).unwrap();
        views.read_record(&target).await.unwrap();
        for reader in [&feed, &views] {
            let held = reader.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(held.content.value().is_some(), counts, "{name}");
            assert_eq!(held.flagged, !counts, "{name}");
            if counts {
                assert_eq!(held.written_at_ms, Some(at));
                assert!(!held.doubtful);
            }
        }
    }
}

/// A write under the dropped scope dated after the renewing delivery but before `until`,
/// within the reduction's tolerance. It models a faulty ordering, which an honest Dispatch
/// refuses: the Dispatch takes the write under the earlier certificate before it takes the
/// renewal. The earlier certificate counts for a write dated before `until` (Dispatch wire
/// 6.2 "Accepting a write" step 4), so every reader takes it: the phone from its feed and
/// from the view, and a tablet that joins afterwards from the list.
#[tokio::test]
async fn test_records_write_within_a_reductions_tolerance_is_taken_by_every_reader() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.clock.advance_ms(CLOCK_TOLERANCE_MS / 2);
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["late"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(from_view.is_empty(), "{from_view:?}");
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(from_list.is_empty(), "{from_list:?}");
    assert!(tablet.shared_record(&key).await.unwrap().is_some());
}

/// A view whose `cert` is a certificate of the writer, signed by the identity and holding
/// the write scope, that no `identity.json` lists, on a write after the cutoff: it has no
/// standing (Dispatch wire 6.2 "Accepting a write" step 4), and every reader refuses the
/// write, from the feed, the view and the list, once the wallet published its record with
/// the renewed certificate, which lacks the write scope. The signer publishes the renewal
/// before the Dispatch takes it, as in the failure path above.
#[tokio::test]
async fn test_records_view_cert_no_identity_json_lists_is_refused() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["late"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    let unlisted = renewal_of(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(unlisted.signed().clone());
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    wallet.receive(None).await.unwrap();

    phone.refresh_identity().await.unwrap();
    let report = phone.receive(None).await.unwrap();
    assert!(
        !flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
    assert_refused_version(&phone, &key).await;
    phone.read_record(&target).await.unwrap();
    let from_view = flagged_rules(&phone.take_events());
    assert!(
        from_view.iter().any(|rule| rule.contains("no standing")),
        "{from_view:?}"
    );
    assert_refused_version(&phone, &key).await;
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let from_list = flagged_rules(&tablet.take_events());
    assert!(
        from_list.iter().any(|rule| rule.contains("no standing")),
        "{from_list:?}"
    );
    assert_refused_version(&tablet, &key).await;
}

/// A write under the earlier certificate dated `before` milliseconds before its `until`,
/// which the Dispatch takes before it takes the closed renewal the signer published, as in
/// the failure path above: what a tablet that joins afterwards flags of it from the list.
async fn rules_for_a_write_before_until(before: u64) -> (Vec<String>, bool) {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.clock.set_ms(until - before);
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    wallet.receive_known(None).await.unwrap();
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    let rules = flagged_rules(&tablet.take_events());
    let held = tablet.shared_record(&key).await.unwrap().unwrap();
    if held.content.value().is_none() {
        assert_refused_version(&tablet, &key).await;
    }
    (rules, held.content.value().is_some())
}

/// A write dated exactly at the earlier certificate's `until` isn't before it: the
/// certificate doesn't count for it (Dispatch wire 6.2 "Accepting a write" step 4).
#[tokio::test]
async fn test_records_write_dated_at_until_is_flagged() {
    let (rules, held) = rules_for_a_write_before_until(0).await;
    assert!(
        rules.iter().any(|rule| rule.contains("step 4")),
        "{rules:?}"
    );
    assert!(!held);
}

/// A write dated a millisecond before the earlier certificate's `until` counts under it
/// (Dispatch wire 6.2 "Accepting a write" step 4).
#[tokio::test]
async fn test_records_write_dated_just_before_until_is_taken() {
    let (rules, held) = rules_for_a_write_before_until(1).await;
    assert!(rules.is_empty(), "{rules:?}");
    assert!(held);
}

// -------------------------------------------------------------------------------------
// Claims

const CLAIM: [u8; 32] = [5; 32];
const ATTEMPT: [u8; 16] = [6; 16];

#[tokio::test]
async fn test_claims_attempt_then_done_keeps_the_settled_proof() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let written = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(written.view.status, ClaimStatus::Attempting);
    assert_eq!(written.view.owner, Some(app.app_id()));
    let condition = app.claim_condition(&CLAIM).await.unwrap();
    let done = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![condition],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    assert_eq!(done.view.status, ClaimStatus::Settled);
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.settled_proof.as_ref(), Some(done.proof.signed()));
    assert_eq!(evidence.keep_until_ms, Some(deadline + RECONCILIATION_MS));
    // A second attempt on a settled claim is refused, with the claim.
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 2, [7; 16], 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    assert_eq!(claim_conflict(&error).unwrap().status, ClaimStatus::Settled);
}

async fn settled(s: &Setup) -> (App, u64) {
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    app.write_claim(
        ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    (app, deadline)
}

#[tokio::test]
async fn test_claims_and_records_hand_over_their_evidence() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    app.put_record(&s.target("n1"), &value(&["a"]), vec![])
        .await
        .unwrap();
    let evidence = app.shared_evidence().await.unwrap();
    // The record write and the two claim entries, each with its certificate and proof, and
    // the SETTLED proof.
    assert_eq!(evidence.ops.len(), 3);
    assert!(
        evidence
            .ops
            .iter()
            .all(|op| op.proof.is_some() && op.cert == *app.cert().signed())
    );
    assert_eq!(evidence.proofs.len(), 1);
    // Once the window ends, the claim's evidence goes, and only the record's stays.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    app.prune_claim_evidence().await.unwrap();
    let evidence = app.shared_evidence().await.unwrap();
    assert_eq!(evidence.ops.len(), 1);
    assert!(evidence.proofs.is_empty());
}

/// The evidence of one record or claim is what the whole collection holds of it, and none of
/// another's.
#[tokio::test]
async fn test_shared_evidence_of_one_record_or_claim_is_read_by_its_key() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    let other = [8; 32];
    app.write_claim(
        ClaimOp::attempt(other, 0, [9; 16], 3600, Some(deadline)),
        vec![],
        ObligationDeadline::At(deadline),
    )
    .await
    .unwrap();
    for name in ["n1", "n2"] {
        app.put_record(&s.target(name), &value(&[name]), vec![])
            .await
            .unwrap();
    }
    let all = app.shared_evidence().await.unwrap().ops;
    let mut by_key = Vec::new();
    for name in ["n1", "n2"] {
        let key = app.record_key(&s.target(name)).unwrap();
        let op = app.kept_record_op(&key).await.unwrap().unwrap();
        let body = SignedOp::peek(&op.op).unwrap();
        assert!(matches!(&body.body().kind, OpKind::RecordPut(put) if put.key == key));
        by_key.push(op);
    }
    let settled = app.kept_claim_ops(&CLAIM).await.unwrap();
    let open = app.kept_claim_ops(&other).await.unwrap();
    assert_eq!((settled.len(), open.len()), (2, 1));
    for (claim, ops) in [(CLAIM, &settled), (other, &open)] {
        assert!(ops.iter().all(|op| {
            let body = SignedOp::peek(&op.op).unwrap();
            matches!(&body.body().kind, OpKind::Claim(c) if c.claim_key == claim)
        }));
    }
    by_key.extend(settled);
    by_key.extend(open);
    assert_eq!(by_key.len(), all.len());
    assert!(by_key.iter().all(|op| all.contains(op)));
    // Nothing for a record or claim the app holds nothing of.
    let none = app.record_key(&s.target("n3")).unwrap();
    assert!(app.kept_record_op(&none).await.unwrap().is_none());
    assert!(app.kept_claim_ops(&[7; 32]).await.unwrap().is_empty());
}

#[tokio::test]
async fn test_shared_evidence_goes_into_the_uploads() {
    let s = Setup::new();
    let (mut app, _) = settled(&s).await;
    app.put_record(&s.target("n1"), &value(&["a"]), vec![])
        .await
        .unwrap();
    // A move's or a loss's uploads carry the shared state's proofs with the evidence kept
    // on its own (Dispatch spec 12.5 step 3, 12.6 step 3).
    let shared = app.shared_evidence().await.unwrap();
    let proofs = app.kept_proofs(None).await.unwrap();
    for proof in shared
        .proofs
        .iter()
        .chain(shared.ops.iter().filter_map(|op| op.proof.as_ref()))
    {
        assert!(proofs.contains(proof));
    }
    // Each proof once: the SETTLED proof is the `done` entry's own.
    for (i, proof) in proofs.iter().enumerate() {
        assert!(!proofs[i + 1..].contains(proof), "a proof twice");
    }
    assert_eq!(proofs.len(), 3);
}

#[tokio::test]
async fn test_claims_tombstone_kept_until_its_window_ends() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    // Inside the window: the Dispatch shows the tombstone, and the evidence stays.
    s.w.clock.set_ms(deadline + 10 * DAY_MS);
    let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.tombstone);
    assert!(read.entries.is_empty());
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 0);
    assert!(app.claim_evidence(&CLAIM).await.unwrap().is_some());
    // Past it: the Dispatch deleted it honestly, and the evidence goes.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    assert!(app.alarm().is_none());
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 1);
    assert!(app.claim_evidence(&CLAIM).await.unwrap().is_none());
}

#[tokio::test]
async fn test_claims_deleted_after_finish_returns_kept_evidence_until_retention_bound() {
    // After a claim's deletion time at the service, `read_claim_with_evidence` returns
    // `ClaimLookup::DeletedAfterFinish` carrying the kept evidence rather than `Absent`,
    // and keeps that evidence until its own retention bound (Dispatch spec 6.3, 10.2;
    // Dispatch wire 6.8).
    use crate::app::ClaimLookup;
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    // An own deadline later than the pinned deadline keeps the evidence past the service's
    // deletion time until `own_deadline + RECONCILIATION_MS`.
    let own_deadline = deadline + 60 * DAY_MS;
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::At(own_deadline))
        .await
        .unwrap();

    // A claim that never existed returns `ClaimLookup::Absent`.
    assert_eq!(
        app.read_claim_with_evidence(&[99; 32]).await.unwrap(),
        ClaimLookup::Absent
    );

    // Past the service's deletion time (`deadline + RECONCILIATION_MS`), the Dispatch
    // answers 404, while this app still keeps evidence until `own_deadline + RECONCILIATION_MS`.
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    let lookup = app.read_claim_with_evidence(&CLAIM).await.unwrap();
    let ClaimLookup::DeletedAfterFinish(evidence) = lookup else {
        panic!("expected DeletedAfterFinish carrying kept evidence, got {lookup:?}");
    };
    assert_eq!(evidence.view.status, ClaimStatus::Settled);
    assert!(evidence.settled_proof.is_some());
    assert_eq!(evidence.own_deadline, ObligationDeadline::At(own_deadline));
    assert_eq!(
        evidence.keep_until_ms,
        Some(own_deadline + RECONCILIATION_MS)
    );
    assert!(app.alarm().is_none());

    // Pruning before our own retention bound keeps the evidence intact.
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 0);
    assert!(matches!(
        app.read_claim_with_evidence(&CLAIM).await.unwrap(),
        ClaimLookup::DeletedAfterFinish(_)
    ));

    // Once our own retention bound passes and evidence is pruned, the claim reads as Absent.
    s.w.clock.set_ms(own_deadline + RECONCILIATION_MS + HOUR);
    // Refresh verified service time so pruning observes the new horizon.
    let _ = app.read_claim_with_evidence(&[99; 32]).await.unwrap();
    assert_eq!(app.prune_claim_evidence().await.unwrap(), 1);
    assert_eq!(
        app.read_claim_with_evidence(&CLAIM).await.unwrap(),
        ClaimLookup::Absent
    );
}

#[tokio::test]
async fn test_claims_reader_of_pin_to_none_tombstone_gets_no_alarm_on_honest_404() {
    // A second app that only ever saw a SETTLED tombstone pinned to "none" has no entry
    // timestamps (`last_entry_ms == None`): an honest `404` 400+ days later must not raise
    // `Alarm::Rollback`, and the kept evidence has a finite retention bound so it prunes
    // cleanly (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    use crate::app::ClaimLookup;
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;

    // Writer opens an attempt pinned to "none" and settles it into a tombstone.
    writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    writer
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();

    // Reader never saw any entry: reading the SETTLED tombstone leaves `last_entry_ms == None`
    // while giving a finite retention bound from the observation time.
    let observed_at = START + DAY_MS;
    s.w.clock.set_ms(observed_at);
    let read = reader.read_claim(&CLAIM).await.unwrap().unwrap();
    assert!(read.view.tombstone);
    assert!(read.entries.is_empty());
    let evidence = reader.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.keep_until_ms, Some(observed_at + MAX_CLAIM_AGE_MS));

    // 400+ days after the last entry, the service deletes the tombstone honestly and returns
    // 404: the reader must not raise a rollback alarm.
    s.w.clock.set_ms(START + MAX_CLAIM_AGE_MS + HOUR);
    let lookup = reader.read_claim_with_evidence(&CLAIM).await.unwrap();
    assert!(
        matches!(lookup, ClaimLookup::DeletedAfterFinish(ref ev) if ev.view.status == ClaimStatus::Settled),
        "expected DeletedAfterFinish without alarm, got {lookup:?}"
    );
    assert!(reader.alarm().is_none());

    // Once the reader's finite retention bound passes, the tombstone evidence prunes cleanly.
    s.w.clock.set_ms(observed_at + MAX_CLAIM_AGE_MS + HOUR);
    let _ = reader.read_claim_with_evidence(&[99; 32]).await.unwrap();
    assert_eq!(reader.prune_claim_evidence().await.unwrap(), 1);
    assert!(reader.claim_evidence(&CLAIM).await.unwrap().is_none());
}

#[tokio::test]
async fn test_claims_non_settled_read_or_feed_entry_never_overwrites_kept_settled_view() {
    // Once an app holds a kept SETTLED view (even proofless from reading a tombstone), neither
    // a later `read_claim` returning a recreated FREE claim at step >= held nor feed entries
    // (`receive` -> `feed_claim_entry` -> `keep_entry`) may overwrite that kept SETTLED view or
    // bump its timestamps (Dispatch spec 6.3, 10.2; Dispatch wire 6.8).
    use pubky_dispatch_core::claims::RECONCILIATION_MS;
    let s = Setup::new();
    let mut writer = s.join("writer").await;
    let mut reader_by_read = s.join("reader-a").await;
    let mut reader_by_feed = s.join("reader-b").await;
    let deadline = START + HOUR;

    // Writer opens an attempt and settles it into a step-2 tombstone.
    writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline)),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();
    writer
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::At(deadline),
        )
        .await
        .unwrap();

    // Both readers only read the SETTLED tombstone (proofless SETTLED view at step 2).
    for reader in [&mut reader_by_read, &mut reader_by_feed] {
        let read = reader.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(read.view.status, ClaimStatus::Settled);
        assert_eq!(read.view.step, 2);
        let ev = reader.claim_evidence(&CLAIM).await.unwrap().unwrap();
        assert_eq!(ev.view.status, ClaimStatus::Settled);
        assert!(ev.settled_proof.is_none());
    }
    let orig_keep_until = reader_by_read
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap()
        .keep_until_ms;

    // Advance past the tombstone deletion bound, sweep the tombstone, and have writer recreate
    // the claim with a failed attempt -> FREE at step 2. Verify that retrying writer's own
    // attempt after a lost answer still recognizes the kept entry (`repeated: true`).
    s.w.clock.set_ms(deadline + RECONCILIATION_MS + HOUR);
    assert!(writer.read_claim(&CLAIM).await.unwrap().is_none());
    let attempt2 = [9u8; 16];
    let later_deadline = deadline + RECONCILIATION_MS + 10 * DAY_MS;
    let first_attempt2 = writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, attempt2, 3600, Some(later_deadline)),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();
    assert!(!first_attempt2.repeated);
    let retried_attempt2 = writer
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, attempt2, 3600, Some(later_deadline)),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();
    assert!(
        retried_attempt2.repeated,
        "own attempt entry on recreated claim must stay kept for idempotent retry"
    );
    writer
        .write_claim(
            ClaimOp::failed(CLAIM, 1, attempt2),
            vec![],
            ObligationDeadline::At(later_deadline),
        )
        .await
        .unwrap();

    // 1. Direct `read_claim` returns the service's FREE view at step 2, while kept evidence
    // stays SETTLED at step 2 with its original retention bound untouched.
    let fresh = reader_by_read.read_claim(&CLAIM).await.unwrap().unwrap();
    assert_eq!(fresh.view.status, ClaimStatus::Free);
    assert_eq!(fresh.view.step, 2);
    let kept_after_read = reader_by_read
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_after_read.view.status, ClaimStatus::Settled);
    assert_eq!(kept_after_read.view.step, 2);
    assert_eq!(kept_after_read.keep_until_ms, orig_keep_until);

    // 2. Routine `receive()` walking the recreated FREE entries in the feed likewise leaves the
    // kept SETTLED view and its original retention bound intact.
    reader_by_feed.receive(None).await.unwrap();
    let kept_after_feed = reader_by_feed
        .claim_evidence(&CLAIM)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept_after_feed.view.status, ClaimStatus::Settled);
    assert_eq!(kept_after_feed.view.step, 2);
    assert_eq!(kept_after_feed.keep_until_ms, orig_keep_until);
}

#[tokio::test]
async fn test_claims_missing_before_its_window_is_a_rollback() {
    let s = Setup::new();
    let (mut app, deadline) = settled(&s).await;
    s.w.clock.set_ms(deadline + DAY_MS);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    let error = app.read_claim(&CLAIM).await.unwrap_err();
    assert!(
        matches!(error, AppError::Alarm(Alarm::Rollback { .. })),
        "{error:?}"
    );
}

/// What an app that saw `CLAIM`'s attempt open, pinned to `deadline`, and still open at each
/// of `reads`, makes of the claim gone at `gone_at`: whether it raises the alarm.
async fn open_claim_gone_at(deadline: Option<u64>, reads: &[u64], gone_at: u64) -> bool {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, deadline),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
    for at in reads {
        s.w.clock.set_ms(*at);
        let read = app.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(read.view.status, ClaimStatus::Attempting);
    }
    s.w.clock.set_ms(gone_at);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    let read = app.read_claim_with_evidence(&CLAIM).await;
    if matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))) {
        assert!(app.alarm().is_some());
        return true;
    }
    let Ok(crate::app::ClaimLookup::DeletedAfterFinish(evidence)) = read else {
        panic!("neither the alarm nor the kept evidence: {read:?}");
    };
    // The outcome isn't known: the view stays as it was, for good, and doubtful.
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    assert_eq!(evidence.keep_until_ms, None);
    assert!(app.claim_doubt(&CLAIM).await.unwrap().unwrap().doubtful());
    assert!(app.alarm().is_none());
    false
}

#[tokio::test]
async fn test_claims_open_missing_is_a_rollback_until_the_service_may_delete_it() {
    // An attempt the app saw open may have been resolved since, and its claim deleted: its
    // absence is a rollback until the pinned deadline plus the reconciliation window, or 400
    // days after its last entry, and none from that instant (Dispatch wire 6.8).
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let deadline = START + DAY_MS;
    let window = deadline + RECONCILIATION_MS;
    assert!(open_claim_gone_at(Some(deadline), &[], window - 1).await);
    assert!(!open_claim_gone_at(Some(deadline), &[], window).await);
    let aged = START + MAX_CLAIM_AGE_MS;
    assert!(open_claim_gone_at(None, &[], aged - 1).await);
    assert!(!open_claim_gone_at(None, &[], aged).await);
}

#[tokio::test]
async fn test_claims_open_missing_counts_from_the_last_read_that_showed_it_open() {
    // The entry that resolves an attempt a read showed open comes no earlier than that read,
    // so with a pin to "none" the service keeps the claim 400 days from then at least. A
    // pinned deadline doesn't move (Dispatch wire 6.8).
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let last = START + 399 * DAY_MS;
    let reads = [START + 100 * DAY_MS, last];
    let aged = last + MAX_CLAIM_AGE_MS;
    assert!(open_claim_gone_at(None, &reads, START + MAX_CLAIM_AGE_MS).await);
    assert!(open_claim_gone_at(None, &reads, aged - 1).await);
    assert!(!open_claim_gone_at(None, &reads, aged).await);
    assert!(!open_claim_gone_at(Some(START + DAY_MS), &reads, last + 1).await);
}

#[tokio::test]
async fn test_claims_missing_tells_a_pin_beside_a_deadline_set_later() {
    // Found deleted before the app has said what deadline it computes: the pin is told when it
    // does, and not when it says the same again.
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline));
    app.write_claim(attempt, vec![], ObligationDeadline::NotKnown)
        .await
        .unwrap();
    // Not before it is found deleted.
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    app.set_obligation_deadline(&CLAIM, ObligationDeadline::NotKnown)
        .await
        .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    assert_eq!(pins_told(&app.take_events()), 0);
    for times in [1, 0] {
        app.set_obligation_deadline(&CLAIM, ObligationDeadline::NoDeadline)
            .await
            .unwrap();
        assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
        assert_eq!(pins_told(&app.take_events()), times);
    }
}

#[tokio::test]
async fn test_claims_open_missing_is_doubtful_whatever_its_orphan_after() {
    // An attempt may be orphaned later than the service may delete its claim. Once the claim
    // is found gone the attempt may have been carried out, and the service, which holds
    // nothing of it, takes another one: only the doubt holds that back (Dispatch wire 6.8).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let deadline = START + DAY_MS;
    let long = 45 * DAY_MS / 1000;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, long, Some(deadline)),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    // Still there: its owner has it, and nobody else may attempt.
    app.read_claim(&CLAIM).await.unwrap().unwrap();
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(!doubt.doubtful(), "{doubt:?}");
    s.w.dispatch.lock().shared.claims.remove(&CLAIM);
    assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
    assert!(doubt.doubtful());
    assert_eq!(app.doubtful_claims().await.unwrap().len(), 1);
    // Another attempt is taken, so the claim is there again and its attempt isn't orphaned. The
    // one before may still have been carried out.
    let later = deadline + 60 * DAY_MS;
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, [7; 16], long, Some(later)),
        vec![],
        ObligationDeadline::At(later),
    )
    .await
    .unwrap();
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
}

#[tokio::test]
async fn test_claims_finished_missing_counts_from_the_last_read_that_showed_it_open() {
    // An app that saw an attempt open, then the claim finished without its entries, knows the
    // last entry came no earlier than the read that still showed the attempt open (Dispatch
    // wire 6.8).
    use crate::app::ClaimLookup;
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let last = START + 100 * DAY_MS;
    for (gone_at, rollback) in [
        (START + MAX_CLAIM_AGE_MS, true),
        (last + MAX_CLAIM_AGE_MS - 1, true),
        (last + MAX_CLAIM_AGE_MS, false),
    ] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        attempt_as(&mut phone, CLAIM, 0, ATTEMPT).await;
        wallet.receive(None).await.unwrap();
        s.w.clock.set_ms(last);
        wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        s.w.clock.advance_ms(HOUR);
        report_as(&mut phone, CLAIM, 1, ATTEMPT, true).await;
        let read = wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        assert!(read.view.tombstone && read.entries.is_empty());
        // The evidence that tells the two apart stays at least as long.
        s.w.clock.set_ms(gone_at);
        wallet.read_claim(&CLAIM).await.unwrap().unwrap();
        assert_eq!(wallet.prune_claim_evidence().await.unwrap(), 0, "{gone_at}");
        s.w.dispatch.lock().shared.claims.remove(&CLAIM);
        let read = wallet.read_claim_with_evidence(&CLAIM).await;
        if rollback {
            assert!(
                matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
                "{read:?}"
            );
        } else {
            assert!(
                matches!(read, Ok(ClaimLookup::DeletedAfterFinish(_))),
                "{read:?}"
            );
        }
    }
}

#[tokio::test]
async fn test_claims_doubt_names_an_early_pin() {
    // A pinned deadline before the app's own, or where the app computes none, is an early pin,
    // and the obligation is doubtful (Dispatch wire 6.8).
    use ObligationDeadline::{At, NoDeadline, NotKnown};
    let deadline = START + DAY_MS;
    for (pinned, own, early) in [
        (Some(deadline), At(deadline + 1), true),
        (Some(deadline), NoDeadline, true),
        (Some(deadline), At(deadline), false),
        (Some(deadline), At(deadline - 1), false),
        (Some(deadline), NotKnown, false),
        (None, At(deadline), false),
        (None, NoDeadline, false),
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, pinned),
            vec![],
            own,
        )
        .await
        .unwrap();
        let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
        assert_eq!(doubt.early_pin, early, "{pinned:?} beside {own:?}");
        assert_eq!(doubt.doubtful(), early, "{pinned:?} beside {own:?}");
    }
}

/// How often `events` tell that `CLAIM`'s pin differs.
fn pins_told(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::ClaimPinDiffers { claim_key } if *claim_key == CLAIM))
        .count()
}

#[tokio::test]
async fn test_claims_missing_tells_a_differing_pin_once() {
    // Any pin that differs from the app's own deadline, early, later or "none" beside a
    // deadline, is told once the service may have deleted the claim, whether the app last saw
    // it finished or with an attempt open, and not again at the next read (Dispatch wire 6.8).
    use ObligationDeadline::{At, NoDeadline, NotKnown};
    use pubky_dispatch_core::claims::MAX_CLAIM_AGE_MS;
    let deadline = START + DAY_MS;
    let window = deadline + RECONCILIATION_MS;
    let aged = START + MAX_CLAIM_AGE_MS;
    for (pinned, own, gone_at, times) in [
        (Some(deadline), NoDeadline, window, 1),
        (Some(deadline), At(deadline + 1), window, 1),
        (Some(deadline), At(deadline - 1), window, 1),
        (Some(deadline), At(deadline), window, 0),
        (Some(deadline), NotKnown, window, 0),
        (None, At(deadline), aged, 1),
        (None, NoDeadline, aged, 0),
    ] {
        for finished in [false, true] {
            let s = Setup::new();
            let mut app = s.join("wallet").await;
            let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, pinned);
            app.write_claim(attempt, vec![], own).await.unwrap();
            if finished {
                let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
                app.write_claim(done, vec![], own).await.unwrap();
            }
            s.w.clock.set_ms(gone_at);
            s.w.dispatch.lock().shared.claims.remove(&CLAIM);
            for times in [times, 0] {
                assert!(app.read_claim(&CLAIM).await.unwrap().is_none());
                assert_eq!(
                    pins_told(&app.take_events()),
                    times,
                    "{pinned:?} beside {own:?}, finished: {finished}"
                );
            }
        }
    }
}

#[tokio::test]
async fn test_claims_open_missing_tells_its_pin_once_until_found_again() {
    // The missing claim is read again after every stub. Its pin isn't told again, over a
    // restart either, until a read finds the claim.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let deadline = START + DAY_MS;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, Some(deadline));
    wallet
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    s.w.clock.set_ms(deadline + RECONCILIATION_MS);
    let claim = s.w.dispatch.lock().shared.claims.remove(&CLAIM).unwrap();
    for (other, found_before, times) in [(21, false, 1), (22, false, 0), (23, true, 1)] {
        if found_before {
            // Back, as after a recovery upload, and gone again.
            let back = claim.clone();
            s.w.dispatch.lock().shared.claims.insert(CLAIM, back);
            assert!(wallet.read_claim(&CLAIM).await.unwrap().is_some());
            s.w.dispatch.lock().shared.claims.remove(&CLAIM);
        }
        // Compacted at once, so the wallet's feed shows both entries as stubs.
        attempt_as(&mut phone, [other; 32], 0, ATTEMPT).await;
        report_as(&mut phone, [other; 32], 1, ATTEMPT, true).await;
        let id = wallet.app_id();
        drop(wallet);
        wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        let from = s.log().len();
        let report = wallet.receive(None).await.unwrap();
        assert_eq!(claim_reads(&s, from), 1);
        assert_eq!(pins_told(&report.events), times, "{:?}", report.events);
    }
}

#[tokio::test]
async fn test_claims_seen_in_the_feed_and_orphaned_is_doubtful() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    phone
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == CLAIM)),
        "{:?}",
        report.events
    );
    let doubt = wallet.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(!doubt.doubtful(), "{doubt:?}");
    s.w.clock.advance_ms(120_000);
    wallet.receive(None).await.unwrap();
    let doubt = wallet.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert_eq!(doubt.orphaned, vec![ATTEMPT]);
    assert_eq!(wallet.doubtful_claims().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_claims_attempt_refused_in_reconcile_mode() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let backup = app.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut restored = App::restore(
        s.env_on(store as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let error = restored
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NotKnown,
        )
        .await
        .unwrap_err();
    assert!(matches!(error, AppError::Refused(_)), "{error:?}");
    // Outcomes aren't attempts.
    app.write_claim(
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
        vec![],
        ObligationDeadline::NotKnown,
    )
    .await
    .unwrap();
}

// -------------------------------------------------------------------------------------
// Batches

#[tokio::test]
async fn test_batch_carries_the_deferred_cursor_move() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    // A note whose body fails check 10: dropped, the cursor move deferred.
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap();
    app.receive_and_look_up(None).await.unwrap();
    assert!(app.cursor().seq >= seq);
    assert!(s.w.dispatch.app(&me).cursor < seq);
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= seq);
}

#[tokio::test]
async fn test_batch_sent_again_never_takes_the_service_cursor_back() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let dropped = |s: &Setup| {
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap()
    };
    // A dropped note defers the cursor move; the next batch carries it, but the service
    // is unavailable, so the batch is kept with that cursor move.
    let (first, _) = dropped(&s);
    app.receive_and_look_up(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    assert!(
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .is_err()
    );
    // The cursor moves on past a later note, on its own.
    let (second, _) = dropped(&s);
    app.receive_and_look_up(None).await.unwrap();
    app.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= second && second > first);
    // The kept batch goes again with its signed operations, but not its stale cursor move.
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
        .await
        .unwrap();
    assert!(s.w.dispatch.app(&me).cursor >= second);
}

#[tokio::test]
async fn test_batch_of_eight_has_no_room_for_the_cursor_and_nine_is_refused() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.bob,
                &s.w.bob_keys,
                &s.w.bob_cert,
                "sample.note",
                json!({ "nothing": 1 }),
                &[me],
            )
            .unwrap();
    app.receive(None).await.unwrap();
    let mut eight = OpBatch::new();
    for n in 0..8u8 {
        eight = eight.op(OpKind::DenyPut { pubky: [n; 32] });
    }
    app.submit_batch(eight.clone()).await.unwrap();
    assert!(s.w.dispatch.app(&me).cursor < seq);
    let nine = eight.op(OpKind::DenyPut { pubky: [9; 32] });
    let error = app.submit_batch(nine).await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

/// Join, write a record, attempt a claim and settle it; what is done is read from the
/// app's state, so a restart goes on from there.
async fn shared_scenario(
    s: &Setup,
    store: Arc<dyn StateStore>,
    approval: &mut Option<JoinRequest>,
) -> Result<(), AppError> {
    let keys = app_keys("wallet");
    let env = s.env_on(Arc::clone(&store));
    let mut app = match App::load(
        env.clone(),
        s.protocol.clone(),
        World::config(),
        keys.app_id_bytes(),
    )
    .await
    {
        Ok(app) => app,
        Err(AppError::Refused(Refusal::NotJoined)) => {
            let request = approval
                .get_or_insert_with(|| s.approve(&keys, &ALL_PERMISSIONS))
                .clone();
            App::join(env, s.protocol.clone(), World::config(), request).await?
        }
        Err(error) => return Err(error),
    };
    app.receive_known(None).await?;
    app.flush_outbox().await?;
    let target = s.target("n1");
    let key = app.record_key(&target)?;
    if app.shared_record(&key).await?.is_none() {
        app.put_record(&target, &value(&["a"]), vec![]).await?;
    }
    let view = app.claim_evidence(&CLAIM).await?.map(|e| e.view);
    if view.is_none() {
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await?;
    }
    let view = app.claim_evidence(&CLAIM).await?.map(|e| e.view);
    if view.is_some_and(|v| v.status != ClaimStatus::Settled) {
        app.write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None)?,
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await?;
    }
    Ok(())
}

#[tokio::test]
async fn test_records_and_claims_crash_at_each_commit_point_apply_once() {
    let commits = {
        let s = Setup::new();
        let counting = Arc::new(FaultStore::new(
            Arc::new(MemoryStore::new()) as Arc<dyn StateStore>,
            StoreFault::None,
        ));
        shared_scenario(&s, Arc::clone(&counting) as Arc<dyn StateStore>, &mut None)
            .await
            .unwrap();
        counting.commits()
    };
    for stop_after in [false, true] {
        for n in 1..=commits {
            let s = Setup::new();
            let inner = Arc::new(MemoryStore::new());
            let fault = Arc::new(FaultStore::new(
                Arc::clone(&inner) as Arc<dyn StateStore>,
                if stop_after {
                    StoreFault::StopAfter(n)
                } else {
                    StoreFault::StopBefore(n)
                },
            ));
            let mut approval = None;
            let first =
                shared_scenario(&s, Arc::clone(&fault) as Arc<dyn StateStore>, &mut approval).await;
            assert!(fault.stopped() && first.is_err(), "commit {n} of {commits}");
            shared_scenario(&s, Arc::clone(&inner) as Arc<dyn StateStore>, &mut approval)
                .await
                .unwrap_or_else(|e| panic!("restart after commit {n} ({stop_after}): {e}"));
            let applied = s.w.dispatch.applied();
            let puts = applied
                .iter()
                .filter(|op| matches!(op.body().kind, OpKind::RecordPut(_)))
                .count();
            let entries = applied
                .iter()
                .filter(|op| matches!(op.body().kind, OpKind::Claim(_)))
                .count();
            assert_eq!(puts, 1, "commit {n} ({stop_after})");
            assert_eq!(entries, 2, "commit {n} ({stop_after})");
            assert!(
                s.w.dispatch.claim(&CLAIM).is_some_and(|c| c.settled),
                "commit {n} ({stop_after})"
            );
        }
    }
}

// -------------------------------------------------------------------------------------
// Kept batches, acceptance, peers, directories and listings

fn denied(s: &Setup, pubky: [u8; 32]) -> usize {
    s.w.dispatch
        .applied()
        .iter()
        .filter(|op| matches!(op.body().kind, OpKind::DenyPut { pubky: p } if p == pubky))
        .count()
}

/// Whether `events` holds [`AppEvent::KeptBatchesWaiting`] for `kept` batches and `code`.
fn kept_waiting(events: &[AppEvent], kept: u64, code: Option<ErrorCode>) -> bool {
    let code = code.map(|code| code.as_str().to_owned());
    events.iter().any(|event| {
        matches!(event, AppEvent::KeptBatchesWaiting { kept: k, code: c } if *k == kept && *c == code)
    })
}

/// Keep a batch whose answer was lost: the Dispatch applied it.
async fn keep_lost_batch(s: &Setup, app: &mut App, pubky: [u8; 32]) {
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky }))
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
}

#[tokio::test]
async fn test_receive_waits_out_the_retry_after_of_a_kept_batch() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = app.receive(None).await.unwrap();
    let limited = Some(ErrorCode::RateLimited);
    assert!(
        kept_waiting(&report.events, 1, limited),
        "{:?}",
        report.events
    );
    // Inside the `retry_after`: the read sends nothing again, and says why.
    let retry_ms = crate::testing::SCRIPTED_RETRY_AFTER_S * 1000;
    s.w.clock.advance_ms(retry_ms - 1_000);
    let report = app.receive(None).await.unwrap();
    assert!(
        kept_waiting(&report.events, 1, limited),
        "{:?}",
        report.events
    );
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // Once it passed, the next read sends it, and its original proof settles it.
    s.w.clock.advance_ms(1_000);
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
    assert_eq!(denied(&s, [9; 32]), 1);
}

fn unknown_code(path: &str, status: u16, retry_after: Option<u64>) -> Fault {
    Fault::UnknownCode {
        path: path.into(),
        status,
        code: "teapot".into(),
        retry_after,
    }
}

fn waiting_on_teapot(events: &[AppEvent]) -> bool {
    events.iter().any(|event| {
        matches!(event, AppEvent::KeptBatchesWaiting { kept: 1, code: Some(code) } if code == "teapot")
    })
}

/// A batch refused with an unknown code stays kept on its first send and on every repeat,
/// whatever the status: the same bytes go again and are applied once (Dispatch wire 7.6).
#[tokio::test]
async fn test_batch_unknown_code_stays_kept_and_goes_again() {
    for status in [400, 403, 409, 408, 425, 429, 500, 503] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.w.dispatch.fail_next(unknown_code("ops", status, None));
        let error = app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .unwrap_err();
        assert!(error.kept_batch().is_some(), "{status}: {error:?}");
        assert_eq!(error.code_text(), Some("teapot"), "{status}: {error:?}");
        assert_eq!(denied(&s, [9; 32]), 0, "{status}");
        s.w.dispatch.fail_next(unknown_code("ops", status, None));
        let report = app.receive(None).await.unwrap();
        assert!(
            waiting_on_teapot(&report.events),
            "{status}: {:?}",
            report.events
        );
        assert_eq!(app.kept_batches().await.unwrap().len(), 1, "{status}");
        app.receive(None).await.unwrap();
        assert!(app.kept_batches().await.unwrap().is_empty(), "{status}");
        assert_eq!(denied(&s, [9; 32]), 1, "{status}");
    }
}

/// An unknown code that asks to try again later, with a `retry_after`, is waited out as
/// `rate_limited` is, and each read meanwhile gives its code. A refusal is not: its
/// `retry_after` holds nothing back (Dispatch wire 7.6).
#[tokio::test]
async fn test_receive_waits_out_the_retry_after_of_an_unknown_code() {
    for (status, waits) in [
        (403, false),
        (408, true),
        (425, true),
        (429, true),
        (503, true),
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        keep_lost_batch(&s, &mut app, [9; 32]).await;
        s.w.dispatch
            .fail_next(unknown_code("ops", status, Some(60)));
        let report = app.receive(None).await.unwrap();
        assert!(waiting_on_teapot(&report.events), "{:?}", report.events);
        s.w.clock.advance_ms(59_000);
        let report = app.receive(None).await.unwrap();
        assert_eq!(waiting_on_teapot(&report.events), waits, "{status}");
        let kept = app.kept_batches().await.unwrap().len();
        assert_eq!(kept, usize::from(waits), "{status}");
        s.w.clock.advance_ms(1_000);
        app.receive(None).await.unwrap();
        assert!(app.kept_batches().await.unwrap().is_empty(), "{status}");
    }
}

/// A refusal about the caller, such as `403 cert_expired`, comes when a request is
/// authenticated, so every request of the read is refused, the kept batch's resend and the
/// feed alike: the read fails, and the batch stays kept until the app's requests are
/// accepted again.
#[tokio::test]
async fn test_receive_refused_about_the_caller_fails_and_keeps_the_batch() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    for _ in 0..8 {
        s.w.dispatch.fail_next(Fault::Error {
            path: "/v1/".into(),
            code: ErrorCode::CertExpired,
            current: json!({}),
        });
    }
    let error = app.receive(None).await.unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::CertExpired), "{error:?}");
    s.w.dispatch.lock().faults.clear();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
}

/// A write that failed on the device keeps that error, also when its kept batch can't be read
/// either.
#[tokio::test]
async fn test_batch_local_failure_stays_the_error_of_a_kept_batch_that_doesnt_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut tx = app.tx().unwrap();
    let id = pubky_dispatch_core::enc::b64(&[7; 16]);
    tx.put(&format!("opq/{id}"), &json!("not a batch")).unwrap();
    app.commit(tx).await.unwrap();
    let failed = AppError::Kept {
        batch_id: [7; 16],
        error: Box::new(AppError::Store(crate::error::StoreError::Full)),
    };
    let error = app.forget_unapplied(failed).await.unwrap();
    assert_eq!(error.kept_batch(), Some([7; 16]));
    assert!(
        matches!(
            error.unkept(),
            AppError::Store(crate::error::StoreError::Full)
        ),
        "{error:?}"
    );
}

/// A kept batch whose record doesn't read fails every read, as it fails every write:
/// corruption doesn't pass silently.
#[tokio::test]
async fn test_receive_with_a_kept_batch_that_doesnt_read_fails() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut tx = app.tx().unwrap();
    let id = pubky_dispatch_core::enc::b64(&[7; 16]);
    tx.put(&format!("opq/{id}"), &json!("not a batch")).unwrap();
    app.commit(tx).await.unwrap();
    for _ in 0..2 {
        let error = app.receive(None).await.unwrap_err();
        assert!(
            matches!(error, AppError::Store(crate::error::StoreError::Corrupt)),
            "{error:?}"
        );
    }
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Store(crate::error::StoreError::Corrupt)),
        "{error:?}"
    );
}

/// A read whose kept batch can't be sent goes on to its feed; when the feed fails too, the
/// read fails, and the wait it met is in no later read's report.
#[tokio::test]
async fn test_receive_that_fails_reports_its_kept_batch_waiting_in_no_later_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    keep_lost_batch(&s, &mut app, [9; 32]).await;
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    // The kept batch's send first takes a fresh service time, a feed read of one item,
    // which passes; the read's page then fails.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 1,
    });
    assert!(app.receive(None).await.is_err());
    s.w.dispatch.lock().faults.clear();
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
    // The next read settles the batch: nothing waits.
    let report = app.receive(None).await.unwrap();
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchesWaiting { .. })),
        "{:?}",
        report.events
    );
}

/// Every way a write's own batch fails once it is kept, at the service time read before its
/// first send or at its send: the error says [`AppError::Kept`] exactly when the batch is
/// still kept, and the batch is kept or dropped as each answer tells (Dispatch wire 6.4).
#[tokio::test]
async fn test_batch_error_says_kept_exactly_when_the_batch_stays() {
    let error_at = |path: &str, code: ErrorCode| Fault::Error {
        path: path.into(),
        code,
        current: json!(null),
    };
    let unreachable = |path: &str| Fault::Unreachable {
        path: path.into(),
        after: 0,
    };
    let cases = [
        // The service time read before the first send: never sent, so kept.
        (
            "time read 403 cert_expired",
            error_at("feed", ErrorCode::CertExpired),
            true,
        ),
        (
            "time read 401 bad_signature",
            error_at("feed", ErrorCode::BadSignature),
            true,
        ),
        (
            "time read 403 not_current",
            error_at("feed", ErrorCode::NotCurrent),
            true,
        ),
        (
            "time read 429",
            error_at("feed", ErrorCode::RateLimited),
            true,
        ),
        (
            "time read 503",
            error_at("feed", ErrorCode::Unavailable),
            true,
        ),
        ("time read network", unreachable("feed"), true),
        // The send, refused at authentication: never applied, dropped.
        (
            "401 bad_signature",
            error_at("ops", ErrorCode::BadSignature),
            false,
        ),
        (
            "403 cert_expired",
            error_at("ops", ErrorCode::CertExpired),
            false,
        ),
        (
            "403 not_current",
            error_at("ops", ErrorCode::NotCurrent),
            false,
        ),
        // Refused for good at or after the lookup: dropped.
        ("409 conflict", error_at("ops", ErrorCode::Conflict), false),
        ("400", error_at("ops", ErrorCode::BadRequest), false),
        // Anything that may pass with the same bytes later: kept.
        (
            "401 stale_timestamp",
            error_at("ops", ErrorCode::StaleTimestamp),
            true,
        ),
        (
            "409 identity_needed",
            error_at("ops", ErrorCode::IdentityNeeded),
            true,
        ),
        ("410 moved", error_at("ops", ErrorCode::Moved), true),
        ("429", error_at("ops", ErrorCode::RateLimited), true),
        ("503", error_at("ops", ErrorCode::Unavailable), true),
        ("503 staged", error_at("ops", ErrorCode::Staged), true),
        ("network", unreachable("ops"), true),
        (
            "answer lost",
            Fault::LoseAnswer { path: "ops".into() },
            true,
        ),
        (
            "answer that doesn't read",
            Fault::LeaveOut {
                path: "ops".into(),
                member: "proofs".into(),
            },
            true,
        ),
    ];
    for (name, fault, stays) in cases {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        // A first send reads the service time only when the one held is over a day old.
        if name.starts_with("time read") {
            s.w.clock
                .advance_ms(crate::app::provider::RECENT_SERVICE_TIME_MS + 1);
        }
        s.w.dispatch.fail_next(fault);
        let error = app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .unwrap_err();
        let kept = app.kept_batches().await.unwrap();
        assert_eq!(kept.len(), usize::from(stays), "{name}: {error:?}");
        assert_eq!(
            error.kept_batch(),
            kept.first().map(|(id, _)| *id),
            "{name}: {error:?}"
        );
    }
}

/// An alarm raised once the write's own batch is kept, here by a service time that goes
/// back (Dispatch spec 10.1): the app stops, the batch stays kept, and the error says so
/// with the alarm inside.
#[tokio::test]
async fn test_batch_kept_when_an_alarm_stops_the_write_says_so() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    s.w.clock.set_ms(s.w.clock.now_ms() - 60_000);
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert!(matches!(error.unkept(), AppError::Alarm(_)), "{error:?}");
    let kept = app.kept_batches().await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(error.kept_batch(), Some(kept[0].0), "{error:?}");
}

/// The reply grant a send owes goes in a kept batch of its own; an alarm that stops
/// it is the app's own failure, kept batch or not, and fails the send rather than queueing
/// the message for another try.
#[tokio::test]
async fn test_send_stopped_by_an_alarm_in_its_kept_reply_grant_fails() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    s.w.clock.set_ms(s.w.clock.now_ms() - 60_000);
    let error = app.send(s.note("one")).await.unwrap_err();
    assert!(matches!(error.unkept(), AppError::Alarm(_)), "{error:?}");
    assert_eq!(app.kept_batches().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_batch_kept_on_a_retryable_refusal_and_sent_again() {
    for code in [
        ErrorCode::Unavailable,
        ErrorCode::RateLimited,
        ErrorCode::StaleTimestamp,
    ] {
        let s = Setup::new();
        let mut app = s.join("wallet").await;
        s.w.dispatch.fail_next(Fault::Error {
            path: "ops".into(),
            code,
            current: json!(null),
        });
        let error = app
            .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some(code));
        assert_eq!(denied(&s, [9; 32]), 0);
        // The next write sends the kept batch first, the same bytes, then its own.
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
            .await
            .unwrap();
        assert_eq!(denied(&s, [9; 32]), 1, "{code}");
        assert_eq!(denied(&s, [8; 32]), 1, "{code}");
        let events = app.take_events();
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::BatchRefused { .. })),
            "{code}: {events:?}"
        );
    }
}

#[tokio::test]
async fn test_batch_kept_and_refused_for_good_later_is_reported() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Unavailable,
        current: json!(null),
    });
    assert!(
        app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
            .await
            .is_err()
    );
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [8; 32] }))
        .await
        .unwrap();
    let events = app.take_events();
    assert!(
        events.iter().any(
            |e| matches!(e, AppEvent::BatchRefused { code, .. } if code == "permission_missing")
        ),
        "{events:?}"
    );
    assert_eq!(denied(&s, [9; 32]), 0);
    assert_eq!(denied(&s, [8; 32]), 1);
    // Dropped: not sent again.
    app.flush_outbox().await.unwrap();
    assert_eq!(denied(&s, [9; 32]), 0);
    // A duty event: a load delivers it again until it is acknowledged.
    let mut loaded = App::load(s.env(), s.protocol.clone(), World::config(), app.app_id())
        .await
        .unwrap();
    let again = loaded.take_events();
    assert!(
        again.iter().any(|e| e.is_duty()
            && matches!(e, AppEvent::BatchRefused { code, .. } if code == "permission_missing")),
        "{again:?}"
    );
}

#[tokio::test]
async fn test_batch_refused_for_good_is_the_callers_error_and_not_kept() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::PermissionMissing,
        current: json!(null),
    });
    let error = app
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::PermissionMissing));
    app.flush_outbox().await.unwrap();
    assert_eq!(denied(&s, [9; 32]), 0);
}

#[tokio::test]
async fn test_claims_attempt_answer_lost_is_checked_when_sent_again() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .is_err()
    );
    // The next write sends it again; its proof gets the attempt's checks and is kept.
    app.submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    let events = app.take_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::AttemptNotHeld { .. })),
        "{events:?}"
    );
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    assert_eq!(evidence.view.owner, Some(app.app_id()));
}

fn claim_changes(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::ClaimChanged { claim_key } if *claim_key == CLAIM))
        .count()
}

#[tokio::test]
async fn test_claims_entry_met_again_raises_one_change() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(
        app.write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .is_err()
    );
    // The read sends the kept attempt again, whose proof the app keeps, then meets the
    // same entry in its feed: one change.
    let report = app.receive(None).await.unwrap();
    assert_eq!(claim_changes(&report.events), 1, "{:?}", report.events);
    let evidence = app.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(evidence.view.status, ClaimStatus::Attempting);
    // Its own next entry changes the claim again.
    let done = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    assert_eq!(done.view.status, ClaimStatus::Settled);
    assert_eq!(claim_changes(&app.take_events()), 1);
}

/// The claim reads (`GET /claims`) in the router's log from `from` on.
fn claim_reads(s: &Setup, from: usize) -> usize {
    s.log()[from..]
        .iter()
        .filter(|line| line.starts_with("GET ") && line.contains("/claims/"))
        .count()
}

async fn attempt_as(app: &mut App, claim: [u8; 32], step: u64, attempt: [u8; 16]) {
    app.write_claim(
        ClaimOp::attempt(claim, step, attempt, 3600, None),
        vec![],
        ObligationDeadline::NoDeadline,
    )
    .await
    .unwrap();
}

async fn report_as(app: &mut App, claim: [u8; 32], step: u64, attempt: [u8; 16], done: bool) {
    let op = if done {
        ClaimOp::done(claim, step, attempt, Basis::Owner, None).unwrap()
    } else {
        ClaimOp::failed(claim, step, attempt)
    };
    app.write_claim(op, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_claims_compacted_entry_has_the_claim_read_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    phone.receive(None).await.unwrap();
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Attempting);
    // The done settles the claim, which is compacted at once: the phone's feed shows both
    // entries as stubs, naming no claim, so it reads the claim again at the end of its read.
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let feed = s.log()[from..]
        .iter()
        .rposition(|line| line.contains("/feed"))
        .unwrap();
    let read = s.log()[from..]
        .iter()
        .position(|line| line.contains("/claims/"))
        .unwrap();
    assert!(read > feed, "the claim is read after the feed");
    assert_eq!(claim_changes(&report.events), 1, "{:?}", report.events);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
    assert!(held.view.tombstone);
    // Held as finished now: later stubs don't have it read again.
    let other = [0x41; 32];
    attempt_as(&mut wallet, other, 0, ATTEMPT).await;
    report_as(&mut wallet, other, 1, ATTEMPT, false).await;
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
    assert_eq!(claim_changes(&report.events), 0);
}

#[tokio::test]
async fn test_claims_settled_with_an_attempt_open_is_still_read_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    // The first attempt fails; a second is opened; late evidence settles the first, so the
    // claim is SETTLED with the second attempt still open, and stays live.
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, false).await;
    attempt_as(&mut wallet, CLAIM, 2, [7; 16]).await;
    wallet
        .write_claim(
            ClaimOp::done(CLAIM, 3, ATTEMPT, Basis::Evidence, Some([8; 32])).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
    assert!(!held.view.tombstone);
    // The open attempt's outcome compacts the claim: it comes as a stub, and the phone,
    // which holds the claim SETTLED but not finished, reads it again.
    report_as(&mut wallet, CLAIM, 4, [7; 16], false).await;
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert!(held.view.tombstone);
    assert_eq!(held.view.step, 5);
}

#[tokio::test]
async fn test_claims_own_compacted_entries_of_a_finished_claim_read_nothing() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    // The wallet holds the claim finished from its own proofs; its own entries, compacted,
    // come as stubs in its feed and have nothing read.
    let from = s.log().len();
    wallet.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
}

#[tokio::test]
async fn test_claims_read_again_at_most_a_bound_per_read() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let claims: Vec<[u8; 32]> = (0..crate::app::CLAIM_REREADS_PER_READ + 2)
        .map(|n| [u8::try_from(n).unwrap() + 0x50; 32])
        .collect();
    for claim in &claims {
        attempt_as(&mut wallet, *claim, 0, ATTEMPT).await;
    }
    phone.receive(None).await.unwrap();
    // One claim's done compacts it: every claim the phone follows is marked. The list of claims
    // answers for that one, but not for the others, whose attempts are orphaned by then: one
    // read reads the bound of them, and the rest wait for the next read, which sees no new
    // stub.
    report_as(&mut wallet, claims[0], 1, ATTEMPT, true).await;
    s.w.clock.advance_ms(3_601_000);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), crate::app::CLAIM_REREADS_PER_READ);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    let from = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0);
    let held = phone.claim_evidence(&claims[0]).await.unwrap().unwrap();
    assert!(held.view.tombstone);
}

#[tokio::test]
async fn test_claims_read_again_that_fails_stays_marked() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    attempt_as(&mut wallet, CLAIM, 0, ATTEMPT).await;
    phone.receive(None).await.unwrap();
    report_as(&mut wallet, CLAIM, 1, ATTEMPT, true).await;
    // The claim's read doesn't reach the Dispatch: the feed's read still succeeds, and the
    // claim stays marked.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "claims".into(),
        after: 0,
    });
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_changes(&report.events), 0);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Attempting);
    // Loaded again, as after a crash: the mark was kept, and the next read reads the claim,
    // though its feed shows nothing new.
    let me = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    let from = s.log().len();
    let report = phone.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 1);
    assert_eq!(claim_changes(&report.events), 1);
    let held = phone.claim_evidence(&CLAIM).await.unwrap().unwrap();
    assert_eq!(held.view.status, ClaimStatus::Settled);
}

#[tokio::test]
async fn test_claims_app_without_claims_read_reads_nothing_again() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut writer = s
        .join_with("phone", &[Permission::ClaimsWrite, Permission::ListsRead])
        .await;
    attempt_as(&mut writer, CLAIM, 0, ATTEMPT).await;
    attempt_as(&mut wallet, [0x42; 32], 0, ATTEMPT).await;
    // Every claim item is a stub to it, and it holds its own claim open, but it can't read
    // claims: nothing is read.
    let from = s.log().len();
    writer.receive(None).await.unwrap();
    assert_eq!(claim_reads(&s, from), 0, "{:?}", &s.log()[from..]);
}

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

/// An `attempt` kept and never sent, its service time unverifiable when it was written, and
/// reconcile mode begun before it goes: the read that sends it again first can't verify a
/// time either, and its feed shows the continuity unverified (Dispatch spec 8.3). No new
/// attempt is made in reconcile mode (Dispatch spec 12.4): the batch, never applied, is
/// dropped, and the protocol told of it and its attempt.
#[tokio::test]
async fn test_claims_unsent_kept_attempt_isnt_sent_in_reconcile_mode() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    app.receive(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    s.w.dispatch.lock().faults.clear();
    let kept = error.kept_batch().unwrap();
    assert_eq!(app.kept_batches().await.unwrap()[0].1.kept_ms, None);
    // A month later the service checkpointed past the app's position and dropped the
    // stubs behind it.
    s.w.clock.advance_ms(31 * DAY_MS);
    phone
        .submit_batch(OpBatch::new().op(OpKind::DenyPut { pubky: [9; 32] }))
        .await
        .unwrap();
    {
        let mut inner = s.w.dispatch.lock();
        inner.checkpoint = Some(pubky_dispatch_core::chain::SignedHead::sign(
            &inner.service,
            &inner.identity.public(),
            &inner.tip,
        ));
        inner.dropped_through = inner.seq;
    }
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    app.receive(None).await.unwrap();
    assert!(app.reconcile_mode());
    assert_eq!(app.kept_batches().await.unwrap()[0].0, kept);
    // The next read doesn't send it.
    let report = app.receive(None).await.unwrap();
    let attempts = |s: &Setup| {
        s.w.dispatch
            .applied()
            .iter()
            .filter(|op| matches!(op.body().kind, OpKind::Claim(_)))
            .count()
    };
    assert_eq!(attempts(&s), 0);
    assert!(app.kept_batches().await.unwrap().is_empty());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchDropped { batch_id, .. } if *batch_id == kept)),
        "{:?}",
        report.events
    );
    assert!(
        report.events.iter().any(|e| matches!(
            e,
            AppEvent::AttemptDropped { attempt_id, .. } if *attempt_id == ATTEMPT
        )),
        "{:?}",
        report.events
    );
    // Never sent, so never applied: its end says so, by its ID and by its attempt.
    let dropped = Some(crate::app::KeptBatchStatus::Dropped {
        dropped_at_ms: s.w.clock.now_ms(),
        reason: crate::app::KeptBatchDrop::Unsent,
    });
    assert_eq!(app.kept_batch(kept).await.unwrap(), dropped);
    let by_attempt = app
        .kept_attempt(crate::app::ClaimAttempt {
            claim_key: CLAIM,
            attempt_id: ATTEMPT,
        })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (Some(by_attempt.batch_id), Some(by_attempt.status)),
        (Some(kept), dropped)
    );
}

#[tokio::test]
async fn test_claims_attempt_made_again_returns_the_kept_attempt() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None);
    lost(&s, &mut app, attempt).await;
    app.take_events();
    // Made again at once: the kept batch goes first and takes the claim; this call's own
    // attempt meets `409 conflict` showing the claim held by that attempt, so the call
    // returns its outcome, with its proof.
    let written = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
    assert_eq!(written.view.status, ClaimStatus::Attempting);
    assert_eq!(written.view.owner, Some(app.app_id()));
    assert_eq!(written.proof.body().step, Some(1));
    // The kept batch's settle, in this call, changed the claim the app holds.
    assert_eq!(claim_changes(&app.take_events()), 1);
    assert!(app.kept_batches().await.unwrap().is_empty());
    // Made again once more: nothing changes in that call, and nothing is raised.
    let written = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(claim_changes(&app.take_events()), 0);
}

#[tokio::test]
async fn test_claims_attempt_with_a_new_id_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    lost(
        &s,
        &mut app,
        ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
    )
    .await;
    // A read settles the kept attempt; the protocol, which never saw it, attempts again
    // under a new ID: the earlier attempt isn't this one, so the conflict stands, and its
    // claim shows the app's own attempt holding the claim.
    app.receive(None).await.unwrap();
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert_eq!(view.attempt_id, Some(ATTEMPT));
    assert_eq!(view.owner, Some(app.app_id()));
}

/// Two devices of one app share its keys (Dispatch spec 3.1 "Several devices"). Device A
/// attempts; device B, which read its feed, attempts the same claim under an ID of its own:
/// A's entry is the app's own, but not B's attempt, so B gets the conflict, and only A
/// carries its attempt out.
#[tokio::test]
async fn test_claims_second_device_attempt_under_its_own_id_gets_the_conflict() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    a.set_multi_device(true).await.unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    assert_eq!(a.app_id(), b.app_id());
    attempt_as(&mut a, CLAIM, 0, ATTEMPT).await;
    // Device B reads its feed: A's attempt is the app's own entry, kept at step 0.
    b.receive(None).await.unwrap();
    let error = b
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert_eq!(view.attempt_id, Some(ATTEMPT), "device A's attempt");
    assert_eq!(view.owner, Some(b.app_id()));
    // The same attempt asked again is the app's own entry: repeated.
    let written = b
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
}

/// An own attempt asked again once it is orphaned, its `orphan_after` passed, isn't held by
/// the caller any more: any app may resolve it `unknown` (Dispatch spec 10.2), so the conflict
/// stands.
#[tokio::test]
async fn test_claims_attempt_made_again_once_orphaned_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let attempt = ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None);
    lost(&s, &mut app, attempt).await;
    s.w.clock.advance_ms(120_000);
    let error = app
        .write_claim(attempt, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    let view = claim_conflict(&error).unwrap();
    assert!(view.attempt(&ATTEMPT).unwrap().orphaned, "{view:?}");
    let doubt = app.claim_doubt(&CLAIM).await.unwrap().unwrap();
    assert!(doubt.doubtful(), "{doubt:?}");
}

/// An own outcome of another attempt held at the step asked for is not this entry's
/// outcome: the conflict stands.
#[tokio::test]
async fn test_claims_own_outcome_of_another_attempt_at_the_step_gets_the_conflict() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let other = [0x0d; 16];
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    report_as(&mut app, CLAIM, 1, ATTEMPT, false).await;
    attempt_as(&mut app, CLAIM, 2, other).await;
    report_as(&mut app, CLAIM, 3, other, false).await;
    // `failed` of the first attempt, asked at step 3, where the own `failed` of the second
    // is held.
    let result = app
        .write_claim(
            ClaimOp::failed(CLAIM, 3, ATTEMPT),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await;
    assert!(
        result
            .as_ref()
            .is_err_and(|e| e.code() == Some(ErrorCode::Conflict)),
        "{result:?}"
    );
}

#[tokio::test]
async fn test_claims_outcome_made_again_returns_the_kept_outcome() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    let done = ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap();
    lost(&s, &mut app, done).await;
    app.take_events();
    let written = app
        .write_claim(done, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.attempt_id, ATTEMPT);
    assert_eq!(written.view.status, ClaimStatus::Settled);
    assert_eq!(written.proof.body().step, Some(2));
    assert_eq!(claim_changes(&app.take_events()), 1);
    // A `failed` the same way.
    let other = [0x43; 32];
    attempt_as(&mut app, other, 0, ATTEMPT).await;
    let failed = ClaimOp::failed(other, 1, ATTEMPT);
    lost(&s, &mut app, failed).await;
    let written = app
        .write_claim(failed, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.view.status, ClaimStatus::Free);
}

#[tokio::test]
async fn test_claims_unknown_made_again_returns_the_kept_unknown() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 60, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap();
    s.w.clock.advance_ms(120_000);
    let unknown = ClaimOp::unknown(CLAIM, 1, ATTEMPT);
    lost(&s, &mut phone, unknown).await;
    let written = phone
        .write_claim(unknown, vec![], ObligationDeadline::NoDeadline)
        .await
        .unwrap();
    assert!(written.repeated);
    assert_eq!(written.view.status, ClaimStatus::Free);
}

#[tokio::test]
async fn test_claims_repeated_entry_needs_the_conflict_to_show_it() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    attempt_as(&mut app, CLAIM, 0, ATTEMPT).await;
    let attempting = app.claim_evidence(&CLAIM).await.unwrap().unwrap().view;
    report_as(&mut app, CLAIM, 1, ATTEMPT, true).await;
    let settled = app.claim_evidence(&CLAIM).await.unwrap().unwrap().view;
    let conflict = |view: &ClaimView| Fault::Error {
        path: "ops".into(),
        code: ErrorCode::Conflict,
        current: json!({ "claim": view.to_value() }),
    };
    // The own done is held at the step asked for, but the conflict shows the attempt still
    // open: not that done's outcome.
    let mut open = settled.clone();
    open.status = ClaimStatus::Attempting;
    open.attempts[0].outcome = pubky_dispatch_core::claims::Outcome::Open;
    open.attempts[0].resolved_by = None;
    s.w.dispatch.fail_next(conflict(&open));
    let error = app
        .write_claim(
            ClaimOp::done(CLAIM, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // The own attempt is held at the step asked for, but the conflict shows another owner.
    let mut theirs = attempting.clone();
    theirs.owner = Some([0x55; 16]);
    assert_ne!(theirs.owner, Some(me));
    s.w.dispatch.fail_next(conflict(&theirs));
    let error = app
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, ATTEMPT, 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
}

#[tokio::test]
async fn test_claims_conflict_not_of_the_own_entry_stands() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    // Another app's attempt holds the claim: the conflict stands.
    attempt_as(&mut phone, CLAIM, 0, ATTEMPT).await;
    wallet.receive(None).await.unwrap();
    let error = wallet
        .write_claim(
            ClaimOp::attempt(CLAIM, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // The app's own attempt, past the step asked for: the conflict stands too.
    let other = [0x44; 32];
    attempt_as(&mut wallet, other, 0, ATTEMPT).await;
    report_as(&mut wallet, other, 1, ATTEMPT, false).await;
    let error = wallet
        .write_claim(
            ClaimOp::attempt(other, 0, [9; 16], 3600, None),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
    // Its `failed` made again is its own outcome; a `done` where the own attempt was
    // resolved `failed` is of another type: the conflict.
    let error = wallet
        .write_claim(
            ClaimOp::failed(other, 1, ATTEMPT),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await;
    assert!(error.as_ref().is_ok_and(|w| w.repeated), "{error:?}");
    let error = wallet
        .write_claim(
            ClaimOp::done(other, 1, ATTEMPT, Basis::Owner, None).unwrap(),
            vec![],
            ObligationDeadline::NoDeadline,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(ErrorCode::Conflict));
}

#[tokio::test]
async fn test_send_acceptance_committed_before_the_follow_ups() {
    // The first commit after the append is answered: stopped right after it, the restart
    // sends nothing again.
    let appends = |s: &Setup| {
        s.peer
            .lock()
            .requests
            .iter()
            .filter(|(m, r)| m == "POST" && r == "inbox")
            .count()
    };
    let mut n = 1;
    let (s, inner, approval, queued) = loop {
        let s = Setup::new();
        let inner = Arc::new(MemoryStore::new());
        let fault = Arc::new(FaultStore::new(
            Arc::clone(&inner) as Arc<dyn StateStore>,
            StoreFault::StopAfter(n),
        ));
        let mut approval = None;
        let mut queued = None;
        let first = send_scenario(
            &s,
            Arc::clone(&fault) as Arc<dyn StateStore>,
            &mut approval,
            &mut queued,
        )
        .await;
        assert!(first.is_err(), "the scenario commits more than {n} times");
        if appends(&s) > 0 {
            break (s, inner, approval, queued);
        }
        n += 1;
    };
    let mut approval = approval;
    let mut queued = queued;
    let report = send_scenario(
        &s,
        Arc::clone(&inner) as Arc<dyn StateStore>,
        &mut approval,
        &mut queued,
    )
    .await
    .unwrap();
    assert!(report.queued.is_empty(), "{report:?}");
    assert_eq!(appends(&s), 1, "the commit after the append is {n}");
    let app = App::load(
        s.env_on(inner as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        app_keys("wallet").app_id_bytes(),
    )
    .await
    .unwrap();
    let msg_id = queued.unwrap();
    assert!(accepted(&app.delivery(&msg_id).await.unwrap().unwrap()));
    assert!(app.outbox_record(&msg_id).await.is_none());
}

/// A counterparty whose Pubky ID sorts before bob's, so it is met first.
fn before_bob(s: &Setup) -> [u8; 32] {
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    (0..100)
        .map(|n| IdentityKey::from_secret(seed(&format!("peer/{n}/identity"))).public())
        .find(|pubky| pubky_dispatch_core::enc::pubky_id(pubky) < bob)
        .unwrap()
}

#[tokio::test]
async fn test_send_unreachable_peer_doesnt_hold_up_the_others() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    // A counterparty written to recently, whose Dispatch can't be reached now.
    let other = before_bob(&s);
    let ns = crate::store::client_namespace(&app.app_id());
    let mut tx = crate::app::state::Tx::new(&ns);
    crate::app::directory::put_peer(
        &mut tx,
        &other,
        &crate::app::directory::PeerDispatch {
            known_version: Some(1),
            last_sent_ms: Some(s.w.clock.now_ms()),
        },
    )
    .unwrap();
    tx.commit(&StoreHandle::inline(
        Arc::clone(&s.w.store) as Arc<dyn StateStore>
    ))
    .await
    .unwrap();
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    assert!(matches!(
        app.refresh_identity().await.unwrap(),
        crate::app::IdentityRefresh::Newer { .. }
    ));
    app.flush_outbox().await.unwrap();
    assert_eq!(
        s.peer.lock().peers[&s.w.alice.public()].version(),
        doc.version()
    );
    // Only the Dispatch still owed is tried again.
    s.peer.lock().requests.clear();
    app.flush_outbox().await.unwrap();
    assert!(s.peer.routes().is_empty(), "{:?}", s.peer.routes());
}

/// A Dispatch that takes `ms` of the app's clock for each request and then fails to connect,
/// as a slow Dispatch that is down.
struct SlowDown {
    clock: Arc<crate::clock::TestClock>,
    ms: u64,
}

impl Transport for SlowDown {
    fn send(
        &self,
        _: crate::transport::Request,
    ) -> crate::transport::BoxFuture<
        '_,
        Result<crate::transport::Response, crate::error::TransportError>,
    > {
        Box::pin(async move {
            self.clock.advance_ms(self.ms);
            Err(crate::error::TransportError::Connect("down".into()))
        })
    }
}

/// A slow Dispatch that keeps failing, met first among those owed an app's removal, uses each
/// flush's budget: the healthy Dispatch behind it still gets the removal within two flushes.
#[tokio::test]
async fn test_send_slow_failing_peer_doesnt_starve_the_others() {
    const SLOW: &str = "https://slow.example";
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    let slow_key = (0..100)
        .map(|n| identity(&format!("peer{n}")))
        .find(|key| pubky_dispatch_core::enc::pubky_id(&key.public()) < bob)
        .unwrap();
    let slow = slow_key.public();
    // Its identity.json is published, naming the slow Dispatch.
    let published = PeerDispatch::new(
        slow_key,
        SLOW,
        Arc::clone(&s.w.clock),
        Arc::clone(&s.w.homeserver),
    );
    published
        .add_app(
            "shop",
            &AppSpec::new(&["sample-a"]),
            &["sample.note"],
            false,
        )
        .unwrap();
    s.router.add(
        SLOW,
        Arc::new(SlowDown {
            clock: Arc::clone(&s.w.clock),
            ms: 25_000,
        }) as Arc<dyn Transport>,
    );
    let ns = crate::store::client_namespace(&app.app_id());
    let mut tx = crate::app::state::Tx::new(&ns);
    crate::app::directory::put_peer(
        &mut tx,
        &slow,
        &crate::app::directory::PeerDispatch {
            known_version: Some(1),
            last_sent_ms: Some(s.w.clock.now_ms()),
        },
    )
    .unwrap();
    tx.commit(&StoreHandle::inline(
        Arc::clone(&s.w.store) as Arc<dyn StateStore>
    ))
    .await
    .unwrap();
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    let bob_has_it = || {
        s.peer
            .lock()
            .peers
            .get(&s.w.alice.public())
            .is_some_and(|held| held.version() == doc.version())
    };
    for _ in 0..2 {
        app.flush_outbox().await.unwrap();
        if bob_has_it() {
            break;
        }
    }
    assert!(bob_has_it(), "the healthy Dispatch has the removal");
}

#[tokio::test]
async fn test_directory_floor_only_rises_within_one_answer() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("one")).await.unwrap();
    s.peer.rotate(0).unwrap();
    let (app_id, older, newer) = {
        let inner = s.peer.lock();
        (
            inner.apps[0].cert.app_id(),
            inner.apps[0].receive_keys[0].1.clone(),
            inner.apps[0].receive_keys[1].1.clone(),
        )
    };
    let id = pubky_dispatch_core::enc::zbase32_encode(&app_id);
    s.peer.fail_next(
        "inbox",
        ErrorCode::StaleKey,
        json!({ "receive_keys": [ { "app_id": id, "record": newer },
                                  { "app_id": id, "record": older } ],
                "not_current": [], "unknown_kids": [], "added_apps": [], "apps_version": 1 }),
    );
    s.peer.lock().requests.clear();
    let (_, delivery) = app.send(s.note("two")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    let inner = s.peer.lock();
    let current = inner.apps[0].receive_keys[1].0.kid;
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(
        parse_header(last).unwrap().kids().collect::<Vec<_>>(),
        vec![current]
    );
    // Refused once by the script, then sealed to the newer key and taken.
    let appends = inner
        .requests
        .iter()
        .filter(|(m, r)| m == "POST" && r == "inbox")
        .count();
    assert_eq!(appends, 2);
}

#[tokio::test]
async fn test_directory_bad_app_is_skipped_and_the_others_used() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let till = s
        .peer
        .add_app("till", &AppSpec::new(&["sample-a"]), &["sample.note"], true)
        .unwrap();
    {
        let mut inner = s.peer.lock();
        // Till's entry carries the shop's record: it doesn't verify for its App ID.
        inner.apps[1].record = inner.apps[0].record.clone();
    }
    let (msg_id, delivery) = app.send(s.note("hello")).await.unwrap();
    assert!(accepted(&delivery), "{delivery:?}");
    assert_eq!(s.peer.received(), vec![msg_id]);
    let events = app.take_events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AppEvent::UnreachableApp { app_id, .. } if *app_id == till)),
        "{events:?}"
    );
    let inner = s.peer.lock();
    let last = &inner.inbox.last().unwrap().envelope;
    assert_eq!(parse_header(last).unwrap().kids().count(), 1);
}

#[tokio::test]
async fn test_records_listing_stops_when_next_doesnt_move_on() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let listed_before = s.w.dispatch.lock().shared.listings;
    s.w.dispatch.lock().shared.alternate_next = Some(([200; 32], [1; 32]));
    app.list_collection(&items()).await.unwrap();
    let pages = s.w.dispatch.lock().shared.listings - listed_before;
    assert_eq!(pages, 2);
}

#[tokio::test]
async fn test_records_listing_page_of_full_marks_commits_early() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let id = phone.app_id();
    // 120 records on one page, each listed with a mark near the bound: 342 KiB each as
    // stored, about 40 MiB in all, more than one commit takes.
    let names: Vec<String> = (0..120).map(|n| format!("n{n:03}")).collect();
    for name in &names {
        wallet
            .put_record(&s.target(name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES - 64;
    s.w.note(id, "after the writes");
    let mut ordered: Vec<_> = names
        .iter()
        .map(|name| {
            let target = s.target(name);
            let key = phone.record_key(&target).unwrap();
            (pubky_dispatch_core::enc::b64(&key), key, target)
        })
        .collect();
    ordered.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let (_, first, target) = ordered.first().unwrap();
    let (_, last, _) = ordered.last().unwrap();
    drop(phone);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut phone = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    store.fail_put_once(crate::app::records::record_key_of(last).as_bytes());
    assert!(phone.list_collection(&items()).await.is_err());
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(phone.shared_record(first).await.unwrap().is_some());
    assert!(phone.shared_record(last).await.unwrap().is_none());
    assert!(matches!(
        phone.read_record_fresh(target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    assert_eq!(phone.list_collection(&items()).await.unwrap().records, 120);
    for name in [&names[0], &names[119]] {
        let key = phone.record_key(&s.target(name)).unwrap();
        assert!(phone.shared_record(&key).await.unwrap().is_some());
        let mark = phone.record_seen(&key).await.unwrap().unwrap();
        assert!(mark.len() > MAX_SEEN_MARK_BYTES - 64, "{}", mark.len());
    }
}

#[tokio::test]
async fn test_records_listing_pages_by_bytes() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for name in ["n1", "n2", "n3"] {
        app.put_record(&s.target(name), &value(&[name]), vec![])
            .await
            .unwrap();
    }
    // A budget below one view: each page holds its first view alone (Dispatch wire 7.4.9).
    s.w.dispatch.lock().max_page_bytes = 1;
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let first = app.client.records(&id, None, None).await.unwrap();
    assert_eq!(first.records.len(), 1);
    let next = first.next.unwrap();
    let second = app.client.records(&id, Some(&next), None).await.unwrap();
    assert_eq!(second.records.len(), 1);
    assert_ne!(second.records[0].key, first.records[0].key);
    // The app lists the whole collection by `next`.
    let before = s.w.dispatch.lock().shared.listings;
    assert_eq!(app.list_collection(&items()).await.unwrap().records, 3);
    assert_eq!(s.w.dispatch.lock().shared.listings - before, 3);
    // Within the budget, one page holds them all.
    s.w.dispatch.lock().max_page_bytes = crate::testing::MAX_PAGE_BYTES;
    let all = app.client.records(&id, None, None).await.unwrap();
    assert_eq!(all.records.len(), 3);
    assert!(all.next.is_none());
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
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(s, "wallet", scopes);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (wallet, target, key, earlier)
}

/// Whether `app` flagged nothing that names itself, in `events` or among its flagged writes,
/// and holds the record at `key` unflagged.
async fn no_self_flag(app: &App, events: &[AppEvent], key: &[u8; 32]) {
    let me = app.app_id();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { writer, .. } if *writer == me)),
        "{events:?}"
    );
    assert!(
        app.flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me)
    );
    let held = app.shared_record(key).await.unwrap().unwrap();
    assert!(!held.flagged);
}

/// An own write that nothing dates, as a record the next service took from a recovery
/// upload after a loss, under a certificate whose renewal has closed since: the app's own
/// key signed it, so it isn't flagged at the app, read from its view.
#[tokio::test]
async fn test_records_own_undated_write_after_its_renewal_closed_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, target, key, _) = own_write_under_a_closed_renewal(&s).await;
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.uploaded = Some(false);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    no_self_flag(&wallet, &events, &key).await;
}

/// An own write under a certificate whose renewal entry the signer has since purged from
/// `identity.json`: it has no standing there, but the app's own key signed it, so it isn't
/// flagged at the app.
#[tokio::test]
async fn test_records_own_write_after_its_renewal_entry_is_purged_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    wallet.refresh_identity().await.unwrap();
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    no_self_flag(&wallet, &events, &key).await;
}

/// The same write read by another own app, the renewed certificate holding the write scope
/// too: the write names no certificate, and the wallet's listed one counts for it (Dispatch
/// wire 6.2 "Accepting a write" steps 1 and 4), so it is taken, naming no app.
#[tokio::test]
async fn test_records_other_apps_write_after_its_renewal_entry_is_purged_is_taken() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert_eq!(held.writer, wallet.app_id());
}

/// The same write when the renewal dropped the write scope: no certificate of the wallet
/// counts for it, so the checks of what the writer may write fail as before, and it is
/// flagged there with no standing, naming the wallet.
#[tokio::test]
async fn test_records_other_apps_write_after_its_renewal_entry_is_purged_is_flagged() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, _key, earlier) = write_under_a_renewal_closed_to(&s, &["sample-c"]).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::WriteFlagged { writer, reason, .. }
                if *writer == wallet.app_id() && reason.contains("no standing")
        )),
        "{events:?}"
    );
}

/// A write whose body names an app but whose signature doesn't verify, served as a record's
/// current write: nothing names that app. Its body names another identity, a check made
/// before the signature on main.
#[tokio::test]
async fn test_records_unverified_write_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap();
    // The phone's write, its body naming bob's identity, with a signature that doesn't
    // verify.
    let genuine = s.w.dispatch.lock().shared.records[&key].op.clone();
    let mut body = SignedOp::peek(&genuine).unwrap().body().clone();
    body.identity = s.w.bob.public();
    let resigned = SignedOp::sign(&app_keys("phone"), body).unwrap();
    let mut sig = resigned.signed().sig_bytes().unwrap();
    sig[0] ^= 1;
    let forged = pubky_dispatch_core::sig::SignedDoc::from_parts(
        &resigned.signed().body_bytes().unwrap(),
        &sig,
    );
    s.w.dispatch.lock().shared.records.get_mut(&key).unwrap().op = forged;
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert_eq!(wallet.shared_record(&key).await.unwrap(), held);
}

/// A record's view whose version isn't of the write's generation, and nothing else gives one:
/// the version is the service's word, so nothing names the writer.
#[tokio::test]
async fn test_records_implausible_version_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.state.version = RecordVersion::new(99, held.state.version.version);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
}

/// A record's view that carries the genuine write of another record: its writer wrote it
/// for that record, so the service, not the writer, is at fault, and nothing names the
/// writer.
#[tokio::test]
async fn test_records_write_of_another_record_names_no_app() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let (one, two) = (s.target("n1"), s.target("n2"));
    for target in [&one, &two] {
        phone
            .put_record(target, &value(&["a"]), vec![])
            .await
            .unwrap();
    }
    let (key_one, key_two) = (
        phone.record_key(&one).unwrap(),
        phone.record_key(&two).unwrap(),
    );
    wallet.receive(None).await.unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let other = dispatch.shared.records[&key_one].op.clone();
        dispatch.shared.records.get_mut(&key_two).unwrap().op = other;
    }
    wallet.read_record(&two).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
    assert!(wallet.shared_record(&key_two).await.unwrap().is_some());
}

#[tokio::test]
async fn test_records_listing_reads_at_most_its_page_budget_and_goes_on() {
    // Two records more than a call's page budget, one a page: a call lists its budget and
    // says more; the next goes on from there to the end. The call after that starts at the
    // beginning again.
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for n in 0..budget + 2 {
        let name = format!("n{n}");
        app.put_record(&s.target(&name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let listings = || s.w.dispatch.lock().shared.listings;
    let before = listings();
    let first = app.list_collection(&items()).await.unwrap();
    assert!(first.more, "{first:?}");
    assert_eq!(first.records, budget);
    assert_eq!(listings() - before, budget);
    let second = app.list_collection(&items()).await.unwrap();
    assert!(!second.more, "{second:?}");
    assert_eq!(second.records, 2);
    let third = app.list_collection(&items()).await.unwrap();
    assert!(third.more, "{third:?}");
    assert_eq!(third.records, budget);
}

#[tokio::test]
async fn test_records_listing_named_generations_waits_for_the_new_child_or_parent_key() {
    for grant in ["sample-a:shop", "sample-a"] {
        let s = Setup::new();
        let family = Collection::with_permanent_generations(
            "sample.items",
            "sample-a:shop",
            &["sample-a:shop"],
        );
        *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
        let mut writer = join_scoped(&s, "phone", &["sample-a"]).await;
        let target = RecordTarget::new(
            Collection::new(&family.name, family.policy.clone().permanent(Some(1))),
            b"shop",
        );
        writer
            .put_record(&target, &value(&["issued"]), vec![])
            .await
            .unwrap();
        let key = writer.record_key(&target).unwrap();
        let mut reader = join_scoped(&s, "wallet", &["sample-a:other"]).await;
        reader.receive(None).await.unwrap();
        assert!(!reader.listing_owed().await.unwrap());
        assert!(reader.shared_record(&key).await.unwrap().is_none());
        s.w.clock.advance_ms(HOUR);
        let earlier = reader.cert().clone();
        let renewed = renewed_cert_alone(&s, "wallet", &[grant]);
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
        reader.receive(None).await.unwrap();
        assert_eq!(reader.cert().hash(), renewed.hash());
        assert!(family.readable_by(reader.cert()));
        assert!(reader.listing_owed().await.unwrap(), "{grant}");
        let before = s.w.dispatch.lock().shared.listings;
        reader.receive(None).await.unwrap();
        assert_eq!(s.w.dispatch.lock().shared.listings, before, "{grant}");
        assert!(reader.shared_record(&key).await.unwrap().is_none());
        store_parts_for(&s, &renewed);
        reader.receive(None).await.unwrap();
        reader.receive(None).await.unwrap();
        assert!(!reader.listing_owed().await.unwrap());
        let held = reader.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), ["issued"], "{grant}");
    }
}

#[tokio::test]
async fn test_records_retained_child_key_reads_the_same_collection_after_a_parent_grant() {
    let s = Setup::new();
    let family =
        Collection::with_permanent_generations("sample.items", "sample-a:shop", &["sample-a:shop"]);
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let member = Collection::new(&family.name, family.policy.clone().permanent(Some(1)));
    let mut writer = join_scoped(&s, "phone", &["sample-a"]).await;
    let first = RecordTarget::new(member.clone(), b"first");
    writer
        .put_record(&first, &value(&["one"]), vec![])
        .await
        .unwrap();
    let mut reader = join_scoped(&s, "wallet", &["sample-a:shop"]).await;
    reader.receive(None).await.unwrap();
    let key = reader.record_key(&first).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["one"]);
    s.w.clock.advance_ms(HOUR);
    let old = reader.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &old, &renewed, None));
    reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(!reader.listing_owed().await.unwrap());

    let second = RecordTarget::new(member, b"second");
    writer
        .put_record(&second, &value(&["two"]), vec![])
        .await
        .unwrap();
    reader.receive(None).await.unwrap();
    let key = reader.record_key(&second).unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["two"]);

    // An independent gap still needs its listing. Its records use the child key the
    // reader already holds even though the wider bundle has not arrived.
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now - 1, now);
    let before = s.w.dispatch.lock().shared.listings;
    let report = reader.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey))
    );
    assert!(s.w.dispatch.lock().shared.listings > before);
    assert!(!reader.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_records_listing_switching_fixed_policies_covers_the_new_member() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    let alpha = family.sub_scope("alpha").unwrap();
    let beta = family.sub_scope("beta").unwrap();
    for switch in [false, true] {
        let s = Setup::new();
        *s.protocol.collections.lock().unwrap() = Some(vec![alpha.clone(), beta.clone()]);
        let mut reader = s.join("wallet").await;
        let mut writer = s.join("phone").await;
        for n in 0..budget + 2 {
            let target = RecordTarget::new(beta.clone(), format!("item-{n}").as_bytes());
            writer
                .put_record(&target, &value(&["issued"]), vec![])
                .await
                .unwrap();
        }
        s.w.dispatch.lock().max_page_bytes = 1;
        let first = reader
            .list_collection(if switch { &alpha } else { &beta })
            .await
            .unwrap();
        assert!(first.more);
        assert_eq!(first.records, budget);
        let held = reader.records_of(&family.name).await.unwrap();
        assert_eq!(held.len() as u64, if switch { 0 } else { budget });

        // Only a pass that already admitted beta may resume after the first pages.
        let mut page = reader.list_collection(&beta).await.unwrap();
        if page.more {
            page = reader.list_collection(&beta).await.unwrap();
        }
        assert!(!page.more);
        let found = reader.records_of(&family.name).await.unwrap();
        assert_eq!(found.len() as u64, budget + 2, "policy changed: {switch}");
        assert!(
            found
                .iter()
                .all(|r| r.policy == beta.policy && r.content.value().is_some())
        );
    }
}

#[tokio::test]
async fn test_records_listing_named_permanent_generations_restarts_a_narrow_scan() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let family = Collection::with_permanent_generations("sample.items", "sample-a", &["sample-a"]);
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut reader = s.join("wallet").await;
    let mut writer = s.join("phone").await;
    let named = |g| Collection::new(&family.name, family.policy.clone().permanent(Some(g)));
    for n in 0..budget + 2 {
        let key = format!("recipient-{n}");
        writer
            .put_record(
                &RecordTarget::new(named(1), key.as_bytes()),
                &value(&["issued"]),
                vec![],
            )
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let first = reader.list_collection(&named(2)).await.unwrap();
    assert!(first.more);
    assert_eq!(first.records, budget);
    assert!(reader.records_of(&family.name).await.unwrap().is_empty());

    let first = reader.list_collection(&family).await.unwrap();
    assert!(first.more);
    assert_eq!(first.records, budget);
    let second = reader.list_collection(&family).await.unwrap();
    assert!(!second.more);
    assert_eq!(second.records, 2);
    let found = reader.records_of(&family.name).await.unwrap();
    assert_eq!(found.len() as u64, budget + 2);
    assert!(
        found
            .iter()
            .all(|r| r.policy == named(1).policy && r.content.value().is_some())
    );
    let template = RecordTarget::new(family, b"recipient-7");
    assert!(reader.record_key(&template).is_err());
    assert!(
        reader
            .record_op(&template, Some(&value(&["issued"])), vec![])
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_records_list_collections_reads_at_most_its_page_budget_and_goes_on() {
    let budget = u64::from(crate::app::LISTING_PAGES_PER_READ);
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    for n in 0..budget + 2 {
        let name = format!("n{n}");
        app.put_record(&s.target(&name), &value(&[name.as_str()]), vec![])
            .await
            .unwrap();
    }
    s.w.dispatch.lock().max_page_bytes = 1;
    let listings = || s.w.dispatch.lock().shared.listings;
    let before = listings();
    assert!(app.list_collections().await.unwrap(), "more");
    assert_eq!(listings() - before, budget);
    assert!(!app.list_collections().await.unwrap(), "to the end");
    assert_eq!(listings() - before, budget + 2);
    assert!(!app.listing_owed().await.unwrap());
}

#[tokio::test]
async fn test_receive_lists_five_small_collections_at_one_read() {
    // Each collection takes a page, an empty one too. A joining app lists all five at its
    // first read, the two with a record and the three without.
    let s = Setup::new();
    let collections: Vec<Collection> = (0..5)
        .map(|n| {
            Collection::new(
                &format!("sample.items{n}"),
                Policy::new("sample-a", &["sample-a"]),
            )
        })
        .collect();
    *s.protocol.collections.lock().unwrap() = Some(collections.clone());
    let mut writer = s.join("phone").await;
    let mut keys = Vec::new();
    for collection in &collections[..2] {
        let target = RecordTarget::new(collection.clone(), b"first");
        let written = writer.put_record(&target, &value(&["a"]), vec![]).await;
        keys.push(written.unwrap().key);
    }
    let mut reader = s.join("wallet").await;
    assert!(reader.listing_owed().await.unwrap());
    let before = s.w.dispatch.lock().shared.listings;
    let report = reader.receive(None).await.unwrap();
    assert!(!report.more, "{report:?}");
    assert_eq!(s.w.dispatch.lock().shared.listings - before, 5);
    assert!(!reader.listing_owed().await.unwrap());
    for key in keys {
        assert!(reader.shared_record(&key).await.unwrap().is_some());
    }
}

#[test]
fn test_push_setting_debug_hides_the_handles() {
    let setting = crate::client::answers::PushSetting {
        relay_url: "https://relay.example".into(),
        handles: vec!["secret-handle".into()],
        push_key: Some([1; 32]),
        replaces: None,
    };
    let text = format!("{setting:?}");
    assert!(!text.contains("secret"), "{text}");
    assert!(text.contains("handles: 1"), "{text}");
}

// -------------------------------------------------------------------------------------
// The scripted Dispatch's record and claim reads, as the service answers them
// (`crates/pubky-dispatch/src/service/records.rs`, `claims.rs`; Dispatch wire 7.4.8, 7.4.9)

/// A `GET` of `rest` at alice's scripted Dispatch from her app `app`, `None` for the signer:
/// the status, the error code, and whether the answer carries the head.
fn scripted_get(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> (u16, Value, bool) {
    let (status, body, head) = scripted_answer(s, app, rest);
    (status, body["code"].clone(), head)
}

/// The body of a `GET` of `rest` that the scripted Dispatch answers `200`.
fn scripted_page(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> Value {
    let (status, body, _) = scripted_answer(s, app, rest);
    assert_eq!(status, 200, "{body}");
    body
}

/// A `GET` of `rest` at alice's scripted Dispatch: the status, the body and whether the answer
/// carries the head.
fn scripted_answer(s: &Setup, app: Option<[u8; 16]>, rest: &str) -> (u16, Value, bool) {
    use crate::transport::Header;
    use pubky_dispatch_core::http::{self, RequestHeaders, RequestTarget, header};

    let path = format!("/v1/{}/{rest}", s.w.alice.id());
    let mut headers = vec![crate::transport::Header::new(
        pubky_dispatch_core::http::header::IDENTITY,
        &s.w.alice.id(),
    )];
    if let Some(app) = app {
        headers.push(crate::transport::Header::new(
            pubky_dispatch_core::http::header::APP,
            &pubky_dispatch_core::enc::zbase32_encode(&app),
        ));
    } else {
        let created = pubky_dispatch_core::time::rfc3339(s.w.dispatch.created());
        let fields = RequestHeaders {
            identity: s.w.alice.id(),
            timestamp: pubky_dispatch_core::time::rfc3339_seconds(s.w.clock.now_ms()),
            created: Some(created.clone()),
            ..RequestHeaders::default()
        };
        let signature = http::sign_request(
            &s.w.alice,
            &RequestTarget {
                method: "GET",
                path_and_query: &path,
                body: &[],
                origin: ORIGIN,
            },
            &fields,
        );
        headers.extend([
            Header::new(header::TIMESTAMP, &fields.timestamp),
            Header::new(header::CREATED, &created),
            Header::new(
                header::SIGNATURE,
                &pubky_dispatch_core::enc::b64(&signature),
            ),
        ]);
    }
    let response =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: "GET".into(),
                origin: ORIGIN.into(),
                path_and_query: path,
                headers,
                body: Vec::new(),
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    let head = response
        .header(pubky_dispatch_core::http::header::HEAD)
        .is_some();
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    (response.status, body, head)
}

/// A record in `sample.items`, written by the phone; the record's key, as text.
async fn phone_record(s: &Setup, phone: &mut App) -> String {
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    pubky_dispatch_core::enc::b64(&phone.record_key(&target).unwrap())
}

fn items_id(s: &Setup) -> String {
    pubky_dispatch_core::enc::b64(&items().id(&s.w.alice.public(), &s.w.alice.naming_key()))
}

#[tokio::test]
async fn test_scripted_records_by_key_needs_the_read_scope() {
    let s = Setup::new();
    let wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let rest = format!("records/{key}");
    assert_eq!(
        scripted_get(&s, Some(phone.app_id()), &rest),
        (200, Value::Null, true)
    );
    // Refused with the head, as at the service.
    assert_eq!(
        scripted_get(&s, Some(wallet.app_id()), &rest),
        (403, json!("permission_missing"), true)
    );
}

#[tokio::test]
async fn test_scripted_records_signer_reads_none_and_an_app_without_a_record_is_refused_first() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let by_key = format!("records/{key}");
    let list = format!("records?collection={}", items_id(&s));
    // The query is read before the caller: a parameter given twice is 400, the signer's
    // included.
    assert_eq!(
        scripted_get(&s, None, &format!("{list}&limit=1&limit=2")),
        (400, json!("bad_request"), true)
    );
    // The signer reads no records.
    for rest in [&by_key, &list] {
        assert_eq!(
            scripted_get(&s, None, rest),
            (403, json!("permission_missing"), true),
            "{rest}"
        );
    }
    // An own app the Dispatch holds no record for has no key its request verifies with: it
    // meets the first-call refusal at both reads, before the lock, so without the head, as
    // at the service (Dispatch wire 7.1, 7.2; `verify_own_app`). The phone's list shows the
    // record.
    let unknown = Some(app_keys("unknown").app_id_bytes());
    for rest in [&by_key, &list] {
        assert_eq!(
            scripted_get(&s, unknown, rest),
            (403, json!("not_current"), false),
            "{rest}"
        );
    }
    // A query given twice is the endpoint's to refuse, after that refusal.
    assert_eq!(
        scripted_get(&s, unknown, &format!("{list}&limit=1&limit=2")),
        (403, json!("not_current"), false)
    );
    let shown = scripted_page(&s, Some(phone.app_id()), &list)["records"]
        .as_array()
        .map(Vec::len);
    assert_eq!(shown, Some(1));
}

#[tokio::test]
async fn test_scripted_records_query_and_key_are_read_as_the_service_reads_them() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let key = phone_record(&s, &mut phone).await;
    let me = Some(phone.app_id());
    let id = items_id(&s);
    let refused = [
        "records".to_owned(),
        "records?after=AAAA".to_owned(),
        "records?collection=AAAA".to_owned(),
        format!("records?collection={id}&after=AAAA"),
        format!("records?collection={id}&after={key}="),
        format!("records?collection={id}&limit=+5"),
        format!("records?collection={id}&limit=0"),
        format!("records?collection={id}&limit=1001"),
        "records/AAAA".to_owned(),
        format!("records/{key}="),
        format!("records?collection={id}&collection={id}"),
        format!("records?collection={id}&limit=%zz"),
    ];
    for rest in &refused {
        assert_eq!(
            scripted_get(&s, me, rest),
            (400, json!("bad_request"), true),
            "{rest}"
        );
    }
    // Percent-decoded, as at the service.
    let escaped = id.replace('-', "%2D").replace('_', "%5F");
    for rest in [
        format!("records?collection={id}&limit=5"),
        format!("records?collection={id}&after={key}"),
        format!("records?collection={escaped}&limit=%35"),
    ] {
        assert_eq!(scripted_get(&s, me, &rest).0, 200, "{rest}");
    }
}

#[tokio::test]
async fn test_scripted_claims_query_is_read_as_the_service_reads_it() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    let key = pubky_dispatch_core::enc::b64(&CLAIM);
    for rest in [
        "claims?after=AAAA".to_owned(),
        format!("claims?after={key}="),
        "claims?limit=+5".to_owned(),
        "claims?limit=0".to_owned(),
        "claims?limit=1001".to_owned(),
        "claims?limit=5&limit=5".to_owned(),
        "claims?limit=%zz".to_owned(),
    ] {
        let refused = (400, json!("bad_request"), true);
        assert_eq!(scripted_get(&s, me, &rest), refused, "{rest}");
    }
    for rest in ["claims".to_owned(), format!("claims?after={key}&limit=%35")] {
        let page = scripted_page(&s, me, &rest);
        assert_eq!((&page["claims"], &page["next"]), (&json!([]), &json!(null)));
    }
}

#[tokio::test]
async fn test_scripted_records_list_after_compares_the_key_text() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let first = phone_record(&s, &mut phone).await;
    let target = s.target("n2");
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let id = items().id(&s.w.alice.public(), &s.w.alice.naming_key());
    let all = phone.client.records(&id, None, None).await.unwrap();
    let keys: Vec<String> = all
        .records
        .iter()
        .map(|view| pubky_dispatch_core::enc::b64(&view.key))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "by the key text, in ASCII order");
    // Exclusive: after the first key, only the second.
    let after = pubky_dispatch_core::enc::unb64_array::<32>(&keys[0]).unwrap();
    let page = phone.client.records(&id, Some(&after), None).await.unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(pubky_dispatch_core::enc::b64(&page.records[0].key), keys[1]);
    assert!(keys.contains(&first));
}

#[tokio::test]
async fn test_scripted_claims_read_needs_claims_read() {
    let s = Setup::new();
    let reader = s.join("phone").await;
    let tablet = s.join_with("tablet", &[Permission::ReplyAdd]).await;
    let claim = pubky_dispatch_core::enc::b64(&[9u8; 32]);
    let rest = format!("claims/{claim}");
    assert_eq!(
        scripted_get(&s, Some(reader.app_id()), &rest),
        (404, json!("not_found"), true)
    );
    assert_eq!(
        scripted_get(&s, Some(reader.app_id()), "claims/AAAA"),
        (400, json!("bad_request"), true)
    );
    // Without `claims.read`, and the signer, refused before the key is read.
    for app in [Some(tablet.app_id()), None] {
        for rest in [rest.as_str(), "claims/AAAA"] {
            assert_eq!(
                scripted_get(&s, app, rest),
                (403, json!("permission_missing"), true),
                "{app:?} {rest}"
            );
        }
    }
}

/// The peer Dispatch's `409 identity_needed` carries `known_version` beside `current`, as the
/// service's does (Dispatch wire 7.1, 7.6).
#[tokio::test]
async fn test_scripted_peer_identity_needed_carries_known_version() {
    let s = Setup::new();
    let wallet = s.join("wallet").await;
    let request = crate::transport::Request {
        method: "POST".into(),
        origin: PEER_ORIGIN.into(),
        path_and_query: format!("/v1/{}/inbox?apps_version=0", s.w.bob.id()),
        headers: vec![
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::IDENTITY,
                &s.w.alice.id(),
            ),
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::APP,
                &pubky_dispatch_core::enc::zbase32_encode(&wallet.app_id()),
            ),
        ],
        body: Vec::new(),
        timeout: crate::transport::TimeoutClass::Bulk,
    };
    let response = s.peer.transport().send(request).await.unwrap();
    assert_eq!(response.status, 409);
    let body: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(body["code"], json!("identity_needed"));
    assert_eq!(body["current"], json!({ "version": null }));
    assert_eq!(
        body.as_object().unwrap().get("known_version"),
        Some(&Value::Null)
    );
}

// -------------------------------------------------------------------------------------
// Records held unreadable until their keys arrive (Dispatch spec 3.5)

/// A listing a widening renewal owes waits for the keys of the scope it added: listed
/// before them, the record would be held `Unreadable`.
#[tokio::test]
async fn test_records_listing_after_a_widening_waits_for_the_keys() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let key =
        pubky_dispatch_core::enc::unb64_array::<32>(&phone_record(&s, &mut phone).await).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert_alone(&s, "wallet", &["sample-a", "sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    // The key of sample-a is missing, so the listing waits.
    let listings = s.w.dispatch.lock().shared.listings;
    wallet.receive(None).await.unwrap();
    assert_eq!(
        s.w.dispatch.lock().shared.listings,
        listings,
        "no listing yet"
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    // Once the keys arrive, the next read lists, and the record opens.
    store_parts_for(&s, &renewed);
    wallet.receive(None).await.unwrap();
    wallet.receive(None).await.unwrap();
    assert!(s.w.dispatch.lock().shared.listings > listings);
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// The wallet and the phone at data epoch 2, the phone holding its key and the wallet not;
/// the phone writes `n1` sealed at epoch 2, and the wallet reads it from the feed.
async fn record_at_a_new_epoch(s: &Setup, wallet: &mut App, phone: &mut App) -> [u8; 32] {
    wallet.receive_known(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(s, &phone.cert().clone());
    phone.receive_known(None).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.record_key(&target).unwrap()
}

/// A record written at a new data epoch whose key reaches the app late is held
/// `Unreadable`, then opened when the key arrives, without a listing.
#[tokio::test]
async fn test_records_held_unreadable_opens_once_its_key_arrives() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    let listings = s.w.dispatch.lock().shared.listings;
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(s.w.dispatch.lock().shared.listings, listings, "no listing");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::RecordChanged { key: k } if *k == key)),
        "{:?}",
        report.events
    );
}

/// A store whose commits that end an owed reopening fail, as many times as `failing` says.
struct FailingReopen {
    inner: MemoryStore,
    failing: std::sync::Mutex<u32>,
}

impl StateStore for FailingReopen {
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
        let ends_reopen = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.as_slice() == b"reopen")
        });
        let fails = ends_reopen && {
            let mut left = self.failing.lock().unwrap();
            let fails = *left > 0;
            *left = left.saturating_sub(1);
            fails
        };
        if fails {
            return Err(crate::error::StoreError::Unavailable);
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
        let ends_reopen = batch.writes().iter().any(|write| {
            matches!(write, crate::store::Write::Delete { key, .. } if key.as_slice() == b"reopen")
        });
        let fails = ends_reopen && {
            let mut left = self.failing.lock().unwrap();
            let fails = *left > 0;
            *left = left.saturating_sub(1);
            fails
        };
        if fails {
            return Err(crate::error::StoreError::Unavailable);
        }
        self.inner.commit_if(ns, owner, batch)
    }
}

/// The reopening a key owes is kept with the key: when its own commit fails after the key
/// was taken, the read goes on and reports it, and the next read reopens the record held
/// `Unreadable`, though no fetch takes a key again.
#[tokio::test]
async fn test_records_reopening_that_fails_is_made_at_the_next_read() {
    let s = Setup::new();
    let store = Arc::new(FailingReopen {
        inner: MemoryStore::new(),
        failing: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
    );
    // The key arrives, and the reopening's commit fails at each try of that read: after
    // the page, and at the read's end.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ReopeningOwed { .. })),
        "{:?}",
        report.events
    );
    assert!(
        wallet.scope_key(2, "sample-a").is_some(),
        "the key was taken"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert!(held.content.value().is_none(), "not reopened yet");
    // The next read reopens it.
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let ns = crate::store::client_namespace(&wallet.app_id());
    assert!(
        store.get(&ns, b"reopen").unwrap().is_none(),
        "nothing owed after"
    );
}

/// An explicit listing of a record held `Unreadable` opens it once its key is held: the
/// same write, by its item hash, is taken as opened.
#[tokio::test]
async fn test_records_relist_opens_a_record_held_unreadable() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let key = record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    wallet.list_collection(&items()).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive(None).await.unwrap();
    wallet.list_collection(&items()).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
}

/// A record whose value doesn't open with its key held stays `Unreadable`: tried again
/// once, when the key arrives, and flagged then; a later read doesn't try it again.
#[tokio::test]
async fn test_records_unopenable_with_its_key_held_is_tried_once() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    // The phone writes a value sealed under a key that isn't epoch 2's.
    let target = s.target("n1");
    let (_, kind) = phone
        .record_op(&target, Some(&value(&["a"])), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(mut put) = kind else {
        unreachable!("a record op");
    };
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        2,
        "sample-a",
        &put.key,
        &value(&["a"]),
    )
    .unwrap();
    let key = put.key;
    s.w.dispatch
        .app_op(&app_keys("phone"), OpKind::RecordPut(put))
        .unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 }),
        "for now"
    );
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(
        flagged_rules(&report.events).len(),
        1,
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        held.content,
        RecordContent::Unreadable(Unopened::DoesNotOpen),
        "for good"
    );
    // Not tried at every read, nor at a fetch that takes no key.
    for _ in 0..2 {
        let report = wallet.receive(None).await.unwrap();
        assert!(
            flagged_rules(&report.events).is_empty(),
            "{:?}",
            report.events
        );
    }
    wallet.fetch_key_bundle().await.unwrap();
    assert!(flagged_rules(&wallet.take_events()).is_empty());
    // Nor at a later key's arrival: it won't open.
    s.w.next_doc(|body| body.data_epoch = 3);
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert!(wallet.scope_key(3, "sample-a").is_some());
    assert!(
        flagged_rules(&report.events).is_empty(),
        "{:?}",
        report.events
    );
}

// -------------------------------------------------------------------------------------
// A record read now, or an earlier copy kept (Dispatch wire 7.4.9)

#[tokio::test]
async fn test_records_fresh_read_after_a_list_ending_at_an_inbox_entry() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("notes");
    let written = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let id = wallet.app_id();
    let (entry, _) = s.w.note(id, "after the record");
    let page = wallet
        .client
        .records(
            &target
                .collection
                .id(&s.w.alice.public(), &s.w.alice.naming_key()),
            None,
            Some(10),
        )
        .await
        .unwrap();
    assert_eq!(page.seq, entry);
    assert!(page.seq > page.head.seq);
    let get = wallet.client.record(&written.key).await.unwrap();
    assert_eq!(get.head, page.head);
    let listed = page.records.iter().find(|r| r.key == written.key).unwrap();
    assert_eq!(get.view.op, listed.op);
    assert_eq!(get.view.revision, listed.revision);
    assert!(
        !wallet
            .list_collection(&target.collection)
            .await
            .unwrap()
            .more
    );
    for reopen in [false, true] {
        if reopen {
            drop(wallet);
            wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
        }
        match wallet.read_record_fresh(&target).await.unwrap() {
            RecordRead::Fresh(record) => {
                assert_eq!(record.version, written.version);
                assert_eq!(ids(record.content.value()), ["a"]);
            }
            other => panic!("read after listing: {other:?}"),
        }
    }
    // A later hosted absence carries a newer chain head even when the key
    // doesn't have a cached row. Remember it across a cold start.
    phone
        .put_record(&s.target("another"), &value(&["b"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        wallet.read_record_fresh(&s.target("absent")).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::NotFound,
            ..
        }
    ));
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(page.head.seq),
        forked: false,
    });
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Overtaken { .. },
            ..
        }
    ));
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

#[tokio::test]
async fn test_records_key_read_remembers_a_new_head_after_an_interrupted_list() {
    use crate::app::state::{ChainRecord, key};

    let s = Setup::new();
    let wallet = s.join("wallet").await;
    let id = wallet.app_id();
    drop(wallet);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut wallet = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let target = s.target("notes");
    let written = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let (inbox, _) = s.w.note(id, "after the record");
    let earlier = wallet.client.record(&written.key).await.unwrap().head;
    assert!(earlier.seq < inbox);
    assert!(
        !wallet
            .list_collection(&target.collection)
            .await
            .unwrap()
            .more
    );

    phone
        .put_record(&s.target("another"), &value(&["b"]), vec![])
        .await
        .unwrap();
    let later = wallet.client.record(&written.key).await.unwrap().head;
    assert!(later.seq > inbox);
    // The page arrives, but the local certificate read fails before its first commit.
    let certs = format!(
        "ocert/{}/",
        pubky_dispatch_core::enc::zbase32_encode(&phone.app_id())
    );
    store.fail_scan(certs.as_bytes(), 0);
    assert!(matches!(
        wallet.list_collection(&target.collection).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(wallet.state.chain.as_ref().unwrap().newest, Some(later));
    assert_eq!(
        wallet
            .reader()
            .get::<ChainRecord>(key::CHAIN)
            .await
            .unwrap()
            .unwrap()
            .newest,
        Some(earlier.to_value())
    );

    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Overtaken { .. },
            ..
        }
    ));
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

#[tokio::test]
async fn test_records_read_fresh_tells_a_fresh_read_from_a_kept_copy() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    // Read now.
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Fresh(record) => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The wallet drops b, which the phone has seen: the newer write is refused, and the
    // phone keeps its copy.
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::Refused,
        } => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The Dispatch forgets the record: a 404, and the copy kept.
    s.w.dispatch.lock().shared.records.remove(&key);
    match phone.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::NotFound,
        } => assert_eq!(ids(record.content.value()), ["a", "b"]),
        other => panic!("{other:?}"),
    }
    // The Dispatch can't be reached: the copy kept.
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records/".into(),
        after: 0,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(_),
            reason: KeptReason::Unreachable(_),
        }
    ));
    // The read the existing call makes still returns the copy.
    assert!(phone.read_record(&target).await.unwrap().is_some());
}

/// A newer write that fails a check, a value that doesn't open with its key held, keeps
/// the earlier copy.
/// A view that holds another key's write is a failed check of what the service sent, not an
/// answer that says nothing of the record (Dispatch spec 10.3).
#[tokio::test]
async fn test_records_read_fresh_refuses_a_view_with_another_keys_write() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let (target, other) = (s.target("n1"), s.target("n2"));
    let held = wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let another = wallet
        .put_record(&other, &value(&["b"]), vec![])
        .await
        .unwrap();
    let shown = raw_view(&wallet, &another.key).await;
    s.w.dispatch.fail_next(Fault::Replace {
        path: "records/".into(),
        member: "op".into(),
        value: shown["op"].clone(),
    });
    assert_eq!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: Some(held),
            reason: KeptReason::Refused,
        }
    );
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
}

/// A `404` is an absence only to an app with the record's read scope: to another it says
/// nothing of the record, and a record there is refused to it (Dispatch spec 10.3.1).
#[tokio::test]
async fn test_records_read_fresh_without_the_read_scope_is_inconclusive_on_a_404() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let target = s.target("n1");
    let kept = |reason| RecordRead::Kept {
        record: None,
        reason,
    };
    assert_eq!(
        phone.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::NotFound)
    );
    assert_eq!(
        limited.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::Inconclusive)
    );
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert_eq!(
        limited.read_record_fresh(&target).await.unwrap(),
        kept(KeptReason::DispatchRefused {
            code: ErrorCode::PermissionMissing
        })
    );
}

#[tokio::test]
async fn test_records_read_fresh_keeps_a_copy_past_a_write_that_fails_a_check() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    let (_, kind) = phone
        .record_op(&target, Some(&value(&["a", "b"])), vec![])
        .await
        .unwrap();
    let OpKind::RecordPut(mut put) = kind else {
        unreachable!("a record op");
    };
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &[3; 32],
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        &value(&["a", "b"]),
    )
    .unwrap();
    s.w.dispatch
        .app_op(&app_keys("phone"), OpKind::RecordPut(put))
        .unwrap();
    match wallet.read_record_fresh(&target).await.unwrap() {
        RecordRead::Kept {
            record: Some(record),
            reason: KeptReason::Refused,
        } => assert_eq!(ids(record.content.value()), ["a"]),
        other => panic!("{other:?}"),
    }
}

/// The feed's query, as the service reads it: decoded, a parameter given twice refused, and
/// `limit` and `wait` digits only in their ranges; the signer is refused first.
#[tokio::test]
async fn test_scripted_feed_query_is_read_as_the_service_reads_it() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    for rest in [
        "feed?after=1:0&after=1:1",
        "feed?limit=%zz",
        "feed?limit=+5",
        "feed?limit=0&wait=1",
        "feed?limit=501",
        "feed?wait=26",
        "feed?wait=+1",
    ] {
        assert_eq!(
            scripted_get(&s, me, rest),
            (400, json!("bad_request"), true),
            "{rest}"
        );
    }
    for rest in [
        "feed?limit=%35",
        "feed?limit=0",
        "feed?limit=500",
        "feed?after=1%3A0&wait=0",
    ] {
        assert_eq!(scripted_get(&s, me, rest).0, 200, "{rest}");
    }
    assert_eq!(
        scripted_get(&s, None, "feed?limit=1&limit=2"),
        (403, json!("permission_missing"), true)
    );
}

/// A page with no items, as the service answers it (Dispatch wire 7.4.4): no item, `next`
/// where the page starts, `more` when anything follows, the head and the cursor of any page,
/// and the reader's lagging mark kept.
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_ends_where_it_starts() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let me = Some(phone.app_id());
    let generation = s.w.dispatch.lock().tip.generation;
    let last = s.w.dispatch.seq();
    let full = scripted_page(&s, me, "feed");
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .lagging = true;
    let page = scripted_page(&s, me, "feed?limit=0");
    assert_eq!(page["items"], json!([]));
    assert_eq!(
        (
            page["next"].clone(),
            page["scanned_through"].clone(),
            page["more"].clone()
        ),
        (json!(format!("{generation}:0")), json!(0), json!(true))
    );
    assert_eq!(
        (page["head"].clone(), page["cursor"].clone()),
        (full["head"].clone(), full["cursor"].clone())
    );
    let page = scripted_page(&s, me, &format!("feed?after={generation}:{last}&limit=0"));
    assert_eq!(
        (
            page["items"].clone(),
            page["next"].clone(),
            page["more"].clone()
        ),
        (
            json!([]),
            json!(format!("{generation}:{last}")),
            json!(false)
        )
    );
    assert!(
        s.w.dispatch.app(&phone.app_id()).lagging,
        "a page with no items keeps the mark"
    );
}

/// A feed read of `rest` by own app `app` at alice's Dispatch, as the holding transport takes
/// it.
fn feed_read(s: &Setup, app: [u8; 16], rest: &str) -> crate::transport::Request {
    crate::transport::Request {
        method: "GET".into(),
        origin: ORIGIN.into(),
        path_and_query: format!("/v1/{}/{rest}", s.w.alice.id()),
        headers: vec![
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::IDENTITY,
                &s.w.alice.id(),
            ),
            crate::transport::Header::new(
                pubky_dispatch_core::http::header::APP,
                &pubky_dispatch_core::enc::zbase32_encode(&app),
            ),
        ],
        body: Vec::new(),
        timeout: crate::transport::TimeoutClass::Bulk,
    }
}

/// `limit=0` with `wait` at the holding transport, as at the service: `400` from the query,
/// before the read is admitted, so the app's lagging mark stays (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_and_a_wait_keeps_the_lagging_mark() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let app = phone.app_id();
    let transport = s.w.dispatch.holding_transport();
    s.w.dispatch.lock().apps.get_mut(&app).unwrap().lagging = true;
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transport.send(feed_read(&s, app, "feed?limit=0&wait=5")),
    )
    .await
    .expect("answered")
    .unwrap();
    assert_eq!(answer.status, 400);
    assert!(
        s.w.dispatch.app(&app).lagging,
        "a refused read ends no mark"
    );
}

/// `limit=0` with `wait` and nothing to show at the holding transport, as at the service:
/// `400` at once, never held (Dispatch wire 7.4.4).
#[tokio::test]
async fn test_scripted_feed_page_with_no_items_and_a_wait_is_never_held() {
    let s = Setup::new();
    let phone = s.join("phone").await;
    let app = phone.app_id();
    let generation = s.w.dispatch.lock().tip.generation;
    let last = s.w.dispatch.seq();
    let transport = s.w.dispatch.holding_transport();
    let rest = format!("feed?after={generation}:{last}&limit=0&wait=5");
    let answer = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        transport.send(feed_read(&s, app, &rest)),
    )
    .await
    .expect("answered at once, not held")
    .unwrap();
    assert_eq!(answer.status, 400);
    assert_eq!(s.w.dispatch.held_reads(), 0);
}

/// The peer Dispatch reads an append's query first: decoded, a parameter given twice and a
/// missing `apps_version` refused, before admission and the listing.
#[tokio::test]
async fn test_scripted_peer_append_query_is_read_first() {
    let s = Setup::new();
    let wallet = s.join("wallet").await;
    for query in ["apps_version=0&apps_version=0", "apps_version=%zz", ""] {
        let request = crate::transport::Request {
            method: "POST".into(),
            origin: PEER_ORIGIN.into(),
            path_and_query: format!("/v1/{}/inbox?{query}", s.w.bob.id()),
            headers: vec![
                crate::transport::Header::new(
                    pubky_dispatch_core::http::header::IDENTITY,
                    &s.w.alice.id(),
                ),
                crate::transport::Header::new(
                    pubky_dispatch_core::http::header::APP,
                    &pubky_dispatch_core::enc::zbase32_encode(&wallet.app_id()),
                ),
            ],
            body: Vec::new(),
            timeout: crate::transport::TimeoutClass::Bulk,
        };
        let response = s.peer.transport().send(request).await.unwrap();
        assert_eq!(response.status, 400, "{query}");
    }
}

/// The wallet holding `n1` sealed at epoch 2, whose key it lacks, and the key of epoch 3,
/// the current one, so it could write.
async fn record_waiting_for_an_older_key(
    s: &Setup,
    wallet: &mut App,
    phone: &mut App,
) -> RecordTarget {
    record_at_a_new_epoch(s, wallet, phone).await;
    s.w.next_doc(|body| body.data_epoch = 3);
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    let cert = wallet.cert().clone();
    for part in seal_bundle_parts(&s.w.alice, &cert, 3, 3, &has_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: cert.app_id(),
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    wallet.receive_known(None).await.unwrap();
    assert!(wallet.scope_key(3, "sample-a").is_some());
    assert!(wallet.scope_key(2, "sample-a").is_none());
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    assert_eq!(
        wallet.shared_record(&key).await.unwrap().unwrap().content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch: 2 })
    );
    target
}

/// A value the app can't open yet isn't overwritten by an update built on nothing.
#[tokio::test]
async fn test_records_update_waits_for_the_key_of_a_held_value() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = record_waiting_for_an_older_key(&s, &mut wallet, &mut phone).await;
    let key = wallet.record_key(&target).unwrap();
    let held = s.w.dispatch.record(&key).unwrap().state.version;
    let error = wallet
        .update_record(&target, vec![], |_| Some(value(&["mine"])))
        .await
        .unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::NotNow(_))),
        "{error:?}"
    );
    assert_eq!(s.w.dispatch.record(&key).unwrap().state.version, held);
}

/// An explicit write overwrites a value held unopened for want of its key: the caller saw
/// it in `content` and chose to, and the write builds on the version held.
#[tokio::test]
async fn test_records_explicit_write_overwrites_a_value_waiting_for_its_key() {
    for delete in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = record_waiting_for_an_older_key(&s, &mut wallet, &mut phone).await;
        let key = wallet.record_key(&target).unwrap();
        let held = s.w.dispatch.record(&key).unwrap().state.version;
        let written = if delete {
            wallet.delete_record(&target, vec![]).await.unwrap()
        } else {
            wallet
                .put_record(&target, &value(&["mine"]), vec![])
                .await
                .unwrap()
        };
        let expected: Vec<&str> = if delete { vec![] } else { vec!["mine"] };
        assert_eq!(ids(written.content.value()), expected, "delete: {delete}");
        assert!(s.w.dispatch.record(&key).unwrap().state.version > held);
    }
}

/// A read the Dispatch refuses for good is told apart from one it can't answer for now.
#[tokio::test]
async fn test_records_read_fresh_tells_a_refusal_from_an_unreachable_dispatch() {
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    // Without the record's read scope: 403 permission_missing.
    assert_eq!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            record: None,
            reason: KeptReason::DispatchRefused {
                code: ErrorCode::PermissionMissing
            }
        }
    );
    // A 400, for good; a 503, for now.
    s.w.dispatch.fail_next(Fault::Error {
        path: "records/".into(),
        code: ErrorCode::BadRequest,
        current: Value::Null,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::DispatchRefused {
                code: ErrorCode::BadRequest
            },
            ..
        }
    ));
    s.w.dispatch.fail_next(Fault::Error {
        path: "records/".into(),
        code: ErrorCode::Unavailable,
        current: Value::Null,
    });
    assert!(matches!(
        phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Unreachable(_),
            ..
        }
    ));
}

/// The key of `target`'s record, created by `app` and then deleted.
async fn created_and_deleted(app: &mut App, target: &RecordTarget) -> [u8; 32] {
    app.put_record(target, &value(&["a"]), vec![])
        .await
        .unwrap();
    app.delete_record(target, vec![]).await.unwrap();
    app.record_key(target).unwrap()
}

/// A refused first write that is a delete is followed as a delete: once the service forgets
/// it, the app's write creates the record instead of naming it for good (Dispatch spec 8.2,
/// 10.3).
#[tokio::test]
async fn test_records_refused_first_delete_is_written_over_after_a_forget() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.protocol
        .refuses_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let mut phone = s.join("phone").await;
    let read = phone.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(&read, RecordRead::Kept { record: Some(held), reason: KeptReason::Refused }
            if held.flagged && held.content == RecordContent::Unreadable(Unopened::Refused)),
        "{read:?}"
    );
    s.protocol
        .refuses_deletes
        .store(false, std::sync::atomic::Ordering::SeqCst);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    let written = put_over_a_forgotten_delete(&mut phone, &target, &value(&["b"])).await;
    assert_eq!(ids(written.content.value()), ["b"]);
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

#[tokio::test]
async fn test_scripted_records_deleted_key_is_forgotten_once_every_reader_passed() {
    // As at the service (Dispatch spec 10.3): once every current app's cursor is past the
    // delete, the key is forgotten, its read is `404`, and a create at it starts afresh,
    // after the write naming the delete is refused.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
    let rest = format!("records/{}", pubky_dispatch_core::enc::b64(&key));
    assert_eq!(
        scripted_get(&s, Some(phone.app_id()), &rest),
        (404, json!("not_found"), true)
    );
    put_over_a_forgotten_delete(&mut wallet, &target, &value(&["b"])).await;
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
}

#[tokio::test]
async fn test_scripted_records_deleted_key_waits_for_a_lagging_app_too() {
    // As at the service: a lagging app holds the key, with a `missed` item to pass or not,
    // since a listing doesn't show a key the Dispatch forgot; once it reads past the delete,
    // the key goes.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .lagging = true;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "lagging, nothing to pass");
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now, now);
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "lagging, a missed item ahead");
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_deleted_key_a_divergent_upload_names_is_kept() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .shared
        .divergent
        .insert(key, vec![[1; 32].into()]);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_create_after_a_forget_is_taken_only_at_its_newer_version() {
    // The wallet holds the phone's record at version N. The phone deletes it; once both
    // have read past the delete the key is forgotten, and the phone creates it again,
    // keeping what the wallet saw (the sample protocol refuses a write that drops a seen
    // item). The wallet takes the new create, whose version is past every one the key had.
    // A Dispatch that then shows the old write at N again, current past the newer one, gets
    // nothing taken: both versions are authenticated, so it is the Dispatch's rollback, and the
    // wallet raises the alarm and keeps the newer write (Dispatch spec 10.1, 10.3, 8.2).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    read_on(&mut wallet).await;
    let old = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(old.content.value()), vec!["a"]);
    let old_write =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the wallet hasn't read the delete"
    );
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    put_over_a_forgotten_delete(&mut phone, &target, &value(&["a", "b"])).await;
    read_on(&mut wallet).await;
    let new = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(new.content.value()), vec!["a", "b"]);
    assert!(
        new.version > old.version,
        "{:?} after {:?}",
        new.version,
        old.version
    );
    // The old write shown again, as a Dispatch replaying it would.
    s.w.dispatch.lock().shared.records.insert(key, old_write);
    let listed = wallet.list_collection(&items()).await;
    assert!(
        matches!(listed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{listed:?}"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a", "b"]);
    assert_eq!(held.version, new.version);
}

#[tokio::test]
async fn test_scripted_records_create_after_a_forget_is_refused_where_the_mark_rules_it_out() {
    // As above, but the create after the forget drops an item the wallet saw: newer as it
    // is, the protocol's regression check refuses it against the wallet's seen mark, which
    // neither the delete nor the forget clears, and the wallet keeps the delete it held.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    read_on(&mut wallet).await;
    phone.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the wallet hasn't read the delete"
    );
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    put_over_a_forgotten_delete(&mut phone, &target, &value(&["b"])).await;
    read_on(&mut wallet).await;
    // The wallet keeps the delete it read, not the create.
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// A request of `method` to `rest` at alice's scripted Dispatch from her app `app`, as it
/// arrives: the status, the code, whether it carries the head, and its `Dispatch-Server-Time`.
fn scripted_call(
    s: &Setup,
    app: [u8; 16],
    method: &str,
    rest: &str,
) -> (u16, Value, bool, Option<String>) {
    // A `GET` takes no body (Dispatch wire 7.1 Body caps).
    let body = if method == "GET" {
        Vec::new()
    } else {
        b"{}".to_vec()
    };
    scripted_request(s, app, method, rest, body)
}

/// As [`scripted_call`], a `POST` with `body`.
fn scripted_post(
    s: &Setup,
    app: [u8; 16],
    rest: &str,
    body: Vec<u8>,
) -> (u16, Value, bool, Option<String>) {
    scripted_request(s, app, "POST", rest, body)
}

fn scripted_request(
    s: &Setup,
    app: [u8; 16],
    method: &str,
    rest: &str,
    body: Vec<u8>,
) -> (u16, Value, bool, Option<String>) {
    use pubky_dispatch_core::http::header;
    let response =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: method.into(),
                origin: ORIGIN.into(),
                path_and_query: format!("/v1/{}/{rest}", s.w.alice.id()),
                headers: vec![
                    crate::transport::Header::new(header::IDENTITY, &s.w.alice.id()),
                    crate::transport::Header::new(
                        header::APP,
                        &pubky_dispatch_core::enc::zbase32_encode(&app),
                    ),
                ],
                body,
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    let body: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
    (
        response.status,
        body["code"].clone(),
        response.header(header::HEAD).is_some(),
        response.header(header::SERVER_TIME).map(str::to_owned),
    )
}

/// Dispatch wire 7.1 "`Dispatch-Head` on refusals", 7.2: every first call of an own app the
/// Dispatch holds no record for but a batch is refused alike, whatever the route, before the
/// account's lock, as the service does (`verify_own_app`).
#[tokio::test]
async fn test_scripted_first_call_without_a_record_is_refused_alike_at_every_route() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let committed = s.w.dispatch.lock().stamped_ms;
    s.w.clock.advance_ms(61_000);
    // At the last time stamped, since the refusal commits nothing (Dispatch wire 7.1
    // Timestamp).
    let service_time = pubky_dispatch_core::time::rfc3339(committed);
    let unknown = app_keys("unknown").app_id_bytes();
    let claim = pubky_dispatch_core::enc::b64(&[7; 32]);
    for (method, rest) in [
        ("GET", "feed".to_owned()),
        ("GET", "allow".to_owned()),
        ("GET", format!("claims/{claim}")),
        ("GET", "claims".to_owned()),
        ("POST", "recovery/upload".to_owned()),
        ("GET", "directory".to_owned()),
        ("GET", "apps".to_owned()),
        ("PUT", "identity".to_owned()),
    ] {
        assert_eq!(
            scripted_call(&s, unknown, method, &rest),
            (403, json!("not_current"), false, Some(service_time.clone())),
            "{method} {rest}"
        );
    }
    // Not seen, and nothing stamped.
    assert_eq!(s.w.dispatch.app(&unknown).last_seen, None);
    assert_eq!(s.w.dispatch.lock().stamped_ms, committed);
    // A batch that doesn't parse goes on to the batch's checks; one that parses without
    // the app's `app.put` is refused alike (Dispatch wire 7.2).
    let (status, code, _, _) = scripted_call(&s, unknown, "POST", "ops");
    assert_ne!((status, code), (403, json!("not_current")));
    let cursor_only = crate::client::Batch::cursor_only(pubky_dispatch_core::ops::Position {
        generation: 1,
        seq: 1,
    });
    let stamped = pubky_dispatch_core::time::rfc3339(s.w.dispatch.lock().stamped_ms);
    assert_eq!(
        scripted_post(&s, unknown, "ops", cursor_only.body().to_vec()),
        (403, json!("not_current"), false, Some(stamped))
    );
    // An app the Dispatch holds a record for goes on to the route.
    let (status, _, head, _) = scripted_call(&s, phone.app_id(), "GET", "allow");
    assert_eq!((status, head), (200, true));
    // Authentication comes before the staged answer (Dispatch wire 7.3 steps 5 and 7): at a
    // staged account the unrecorded app is refused alike, the phone answered `503 staged`.
    s.w.dispatch.lock().staged = true;
    for rest in ["feed", "recovery/upload"] {
        let (status, code, head, _) = scripted_call(
            &s,
            unknown,
            if rest == "feed" { "GET" } else { "POST" },
            rest,
        );
        assert_eq!(
            (status, code, head),
            (403, json!("not_current"), false),
            "{rest}"
        );
    }
    let (status, code, head, _) = scripted_call(&s, phone.app_id(), "GET", "feed");
    assert_eq!((status, code, head), (503, json!("staged"), true));
    // An account the Dispatch doesn't hold is found missing first (Dispatch wire 7.3 step 2).
    s.w.dispatch.lock().not_hosted_unpinned = true;
    let (status, code, head, _) = scripted_call(&s, unknown, "GET", "feed");
    assert_eq!((status, code, head), (404, json!("not_found"), false));
}

/// The position in the request log of the last request matching `what`.
fn last_request(s: &Setup, what: impl Fn(&str) -> bool) -> Option<usize> {
    s.log().iter().rposition(|line| what(line))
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

/// Dispatch wire 7.4.4: after a `missed` item the app lists its collections before it hands
/// any later item of the read to its protocol, so an entry behind the item is never judged
/// on records the listing would change. Here the note's effect batch follows the listing.
#[tokio::test]
async fn test_records_missed_item_lists_before_a_later_entry_in_the_same_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "after the miss" }),
            &[app.app_id()],
        )
        .unwrap();
    assert!(seq > missed);
    let report = app.receive_known(None).await.unwrap();
    assert!(super::moves::has(&report.events, |e| matches!(
        e,
        AppEvent::Missed { .. }
    )));
    // The read stopped at the item, listed, and read on from it: the note came after.
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let from_item = format!("feed?after=1:{missed}&");
    let read_on = last_request(&s, |l| l.contains(&from_item)).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
    // Processed once, in that read.
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
}

/// A listing a `missed` item owes that fails ends the read at the item: nothing after it
/// is handed over or passed, and the next read lists first, then processes the entry once.
#[tokio::test]
async fn test_records_missed_item_listing_failure_consumes_nothing_after_it() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "after the miss" }),
            &[app.app_id()],
        )
        .unwrap();
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records?collection".into(),
        after: 0,
    });
    app.receive_known(None).await.unwrap_err();
    assert_eq!(handed(&s, &note.msg_id), 0);
    assert!(app.cursor().seq >= missed && app.cursor().seq < seq);
    // Neither the owed listing nor the re-send notice is lost: the notice's writes are
    // committed with the item, and the listing stays owed.
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
    assert!(
        app.protocol_get("sample", format!("missed/{missed}").as_bytes())
            .await
            .unwrap()
            .is_some()
    );
    let ns = crate::store::client_namespace(&app.app_id());
    assert!(s.w.store.get(&ns, b"list_due").unwrap().is_some());
    app.receive_known(None).await.unwrap();
    // The protocol was told of the miss once; the note handed over once, after the listing
    // the next read made first.
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let read_on = last_request(&s, |l| l.contains("/feed?")).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
}

/// Dispatch spec 6.4: a write that can't tell from the store whether an earlier one may go
/// goes nowhere itself. Whichever read of a provider loss's record fails, the last of a block
/// and an unblock stands once the call is made again.
#[tokio::test]
async fn test_write_whose_kept_batch_meets_a_store_failure_never_overtakes_it() {
    let peer = [22; 32];
    for blocks_last in [false, true] {
        for after in 0.. {
            let s = Setup::new();
            let (mut app, store) = join_with_faults(&s).await;
            if blocks_last {
                app.deny(&peer).await.unwrap();
            }
            let change = async |app: &mut App, blocks: bool| {
                if blocks {
                    app.deny(&peer).await
                } else {
                    app.undeny(&peer).await
                }
            };
            // The first change isn't answered, and was never applied: it is kept.
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
            let first = change(&mut app, !blocks_last).await.unwrap_err();
            assert!(first.kept_batch().is_some(), "{first:?}");

            store.fail_get(crate::app::recovery::keys::LOSS.as_bytes(), after);
            let answer = change(&mut app, blocks_last).await;
            let was_never_met = store.withdraw_failing_get();
            if let Err(error) = answer {
                let unavailable = AppError::Store(StoreError::Unavailable);
                assert_eq!(error.unkept(), &unavailable, "read {after}");
                change(&mut app, blocks_last).await.unwrap();
            }
            read_on(&mut app).await;
            assert!(app.kept_batches().await.unwrap().is_empty());
            let is_denied = app.allow_list().await.unwrap().deny.contains(&peer);
            assert_eq!(is_denied, blocks_last, "read {after}");
            if was_never_met {
                assert!(after > 1, "the checks before both batches were failed");
                break;
            }
        }
    }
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

/// Fail the save of a protocol's position in a read, then the read of it in the next call.
async fn fail_a_save_and_its_reload(app: &mut App, store: &FaultStore) {
    use crate::app::order::TOLD_PREFIX;
    let unavailable = AppError::Store(StoreError::Unavailable);
    store.fail_put_once(TOLD_PREFIX.as_bytes());
    assert_eq!(app.receive(None).await.unwrap_err(), unavailable);
    store.fail_scan(TOLD_PREFIX.as_bytes(), 0);
    assert_eq!(app.receive(None).await.unwrap_err(), unavailable);
}

/// Dispatch spec 8.3: after a failed save, a protocol's position is the one the store holds,
/// also when the first try to load it fails.
#[tokio::test]
async fn test_receive_position_after_a_failed_save_and_reload_is_the_stored_one() {
    let s = Setup::new();
    let (mut app, store) = join_with_faults(&s).await;
    let stored = app.told("sample");
    let seq =
        s.w.dispatch
            .push_unreadable(s.w.bob.public(), s.w.clock.now_ms());
    assert!(seq > stored.1);
    fail_a_save_and_its_reload(&mut app, &store).await;
    // A call that reads no feed loads it.
    app.pending_duty_events().await.unwrap();
    assert_eq!(app.told("sample"), stored);
    app.receive(None).await.unwrap();
    assert_eq!(app.told("sample").1, seq);
}

/// Dispatch spec 8.2, 8.3: a failed save followed by a failed reload hands a message to the
/// protocol once, and makes the listing a `missed` item owes before the message behind it.
#[tokio::test]
async fn test_receive_failed_save_and_reload_lose_no_message_and_no_listing() {
    for missed in [None, Some(true), Some(false)] {
        let s = Setup::new();
        let (mut app, store) = join_with_faults(&s).await;
        let shop = s.peer.apps()[0].cert.app_id();
        let note = || {
            let body = json!({ "text": "hello" });
            s.peer
                .send_to(&s.w.dispatch, shop, "sample.note", body, &[app.app_id()])
                .unwrap()
        };
        let before = note().1;
        match missed {
            Some(true) => _ = s.w.dispatch.push_missed(3, START, START + 1),
            Some(false) => _ = s.w.dispatch.push_missed_unparsable(3),
            None => {}
        }
        let (seq, behind) = note();
        let from = s.log().len();
        fail_a_save_and_its_reload(&mut app, &store).await;
        while app.receive_known(None).await.unwrap().more {}
        assert!(app.cursor().seq >= seq);
        for note in [&before, &behind] {
            assert_eq!(handed(&s, &note.msg_id), 1, "{missed:?}");
        }
        let log = &s.log()[from..];
        let listed = log.iter().any(|l| l.contains("records?collection"));
        assert_eq!(listed, missed.is_some(), "{missed:?}");
        assert!(!app.listing_owed().await.unwrap());
    }
}

/// Dispatch spec 8.3: a delete held for its replacement keeps the cursor before it, and reads
/// go on from the position the protocol was told through. After a failed save and a failed
/// reload that is the stored one, so an entry behind the delete is taken by the next read, not
/// only once the hold ends.
#[tokio::test]
async fn test_receive_behind_a_held_delete_goes_on_after_a_failed_save_and_reload() {
    let (s, writer, reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    let id = reader.app_id();
    drop(reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    let mut app = App::load(
        s.env_on(store.clone()),
        s.protocol.clone(),
        World::config(),
        id,
    )
    .await
    .unwrap();
    app.receive_known(None).await.unwrap();
    assert_eq!(app.state.put_backs.len(), 1);
    // From another own app: nothing of the entry is saved before its page is.
    let (seq, _) =
        s.w.dispatch
            .send(
                &s.w.alice,
                &app_keys("creator"),
                writer.cert(),
                "sample.notice",
                json!({ "text": "hi" }),
                &[id],
            )
            .unwrap();
    fail_a_save_and_its_reload(&mut app, &store).await;
    assert!(!app.state.seen.contains(&seq));
    app.receive_known(None).await.unwrap();
    assert_eq!(app.state.put_backs.len(), 1);
    assert!(app.state.seen.contains(&seq));
}

/// A Dispatch that shows one `missed` item after another can't make a read list again and
/// again: each read lists at most once, a later item that owes a listing ends the read
/// there, and the next read lists first. Every entry is still handed over once.
#[tokio::test]
async fn test_records_missed_items_in_a_row_list_once_a_read() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let mut notes = Vec::new();
    for text in ["one", "two", "three"] {
        s.w.dispatch.push_missed(3, START, START + 1);
        let (_, note) = s
            .peer
            .send_to(
                &s.w.dispatch,
                shop,
                "sample.note",
                json!({ "text": text }),
                &[app.app_id()],
            )
            .unwrap();
        notes.push(note);
    }
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    for read in 0..3 {
        let before = listings(&s);
        app.receive_known(None).await.unwrap();
        assert_eq!(listings(&s), before + 1, "read {read}");
        assert_eq!(handed(&s, &notes[read].msg_id), 1, "read {read}");
        if let Some(next) = notes.get(read + 1) {
            assert_eq!(handed(&s, &next.msg_id), 0, "read {read}");
        }
    }
    let before = listings(&s);
    app.receive_known(None).await.unwrap();
    assert_eq!(listings(&s), before);
    assert!(notes.iter().all(|note| handed(&s, &note.msg_id) == 1));
}

/// `missed` items in a row owe one listing, made after the last of them and before the
/// entry behind them, in one read.
#[tokio::test]
async fn test_records_missed_items_side_by_side_share_one_listing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let mut last = 0;
    for _ in 0..3 {
        last = s.w.dispatch.push_missed(3, START, START + 1);
    }
    let (seq, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind them" }),
            &[app.app_id()],
        )
        .unwrap();
    let listings = |s: &Setup| {
        s.log()
            .iter()
            .filter(|l| l.contains("records?collection"))
            .count()
    };
    let before = listings(&s);
    app.receive_known(None).await.unwrap();
    assert_eq!(listings(&s), before + 1);
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 3);
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
    let from_last = format!("feed?after=1:{last}&");
    assert!(
        s.log().iter().any(|l| l.contains(&from_last)),
        "{:?}",
        s.log()
    );
}

/// Dispatch spec 8.2, wire 7.4.4: a `missed` item whose times don't parse asks for no
/// re-send, but still owes the listing, made before the entry behind it.
#[tokio::test]
async fn test_records_missed_item_with_unparsable_times_still_owes_the_listing() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    let missed = s.w.dispatch.push_missed_unparsable(3);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind it" }),
            &[app.app_id()],
        )
        .unwrap();
    app.receive_known(None).await.unwrap();
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    let listed = last_request(&s, |l| l.contains("records?collection")).unwrap();
    let from_item = format!("feed?after=1:{missed}&");
    let read_on = last_request(&s, |l| l.contains(&from_item)).unwrap();
    assert!(listed < read_on, "{:?}", s.log());
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
}

/// While a listing is owed and fails, no owed call of the protocol is made again before
/// it: the read ends at the listing (Dispatch spec 8.2). Once it succeeds, the owed call is
/// made.
#[tokio::test]
async fn test_records_owed_listing_goes_before_the_protocols_owed_calls() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive(None).await.unwrap();
    // The protocol fails its missed-entries call once: the call is owed.
    *s.protocol.sample.failing.lock().unwrap() = 1;
    s.w.dispatch.push_missed(3, START, START + 1);
    // The read that fails the call stops after the item, the listing owed.
    assert!(app.receive(None).await.unwrap().stopped);
    for _ in 0..2 {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "records?collection".into(),
            after: 0,
        });
        app.receive(None).await.unwrap_err();
        assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    }
    app.receive(None).await.unwrap();
    assert_eq!(s.protocol.sample.missed.lock().unwrap().len(), 1);
}

/// A listing that can't be made yet, for want of the scope key of a collection's read
/// scope, stops the read before any entry is handed over; receiving waits for the key, and
/// nothing is passed or lost meanwhile.
#[tokio::test]
async fn test_records_owed_listing_waiting_for_a_key_hands_nothing_over() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.receive_known(None).await.unwrap();
    // The app lacks the key of its read scope at the current epoch.
    let held = app.state.scope_keys.keys.clone();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    let missed = s.w.dispatch.push_missed(3, START, START + 1);
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind it" }),
            &[app.app_id()],
        )
        .unwrap();
    for _ in 0..2 {
        app.receive_known(None).await.unwrap();
        assert_eq!(handed(&s, &note.msg_id), 0);
        assert!(app.cursor().seq >= missed && app.cursor().seq < seq);
    }
    // The key comes back: the next read lists, then hands the entry over once.
    let mut tx = app.tx().unwrap();
    for key in &held {
        tx.put(
            &crate::app::state::key::scope(key.data_epoch, &key.scope),
            key,
        )
        .unwrap();
    }
    app.commit(tx).await.unwrap();
    app.state.scope_keys.keys = held;
    app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
    assert!(app.cursor().seq >= seq);
}

/// `listing_owed` is true from a join, a restore and a `missed` item until a listing runs:
/// while it is, a record's absence from the copy decides nothing.
#[tokio::test]
async fn test_records_listing_owed_until_a_listing_runs() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    assert!(app.listing_owed().await.unwrap(), "after joining");
    app.receive(None).await.unwrap();
    assert!(
        !app.listing_owed().await.unwrap(),
        "after the first read's listing"
    );
    // A missed item whose listing fails: still owed.
    s.w.dispatch.push_missed(3, START, START + 1);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "records?collection".into(),
        after: 0,
    });
    app.receive(None).await.unwrap_err();
    assert!(app.listing_owed().await.unwrap(), "after a missed item");
    app.receive(None).await.unwrap();
    assert!(!app.listing_owed().await.unwrap(), "after the listing ran");
    // A restore owes one too.
    let backup = app.backup().await.unwrap();
    let restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.listing_owed().await.unwrap(), "after a restore");
}

/// A listing that waits for a scope key reads no feed, so the part that answers a
/// full-bundle request never shows there: the app asks again once `KEY_REQUEST_RETRY_MS`
/// has passed. The signer's first answer still lacks the key; its second has it, and the
/// read after lists and hands the entry over. Each waiting read says why nothing arrives,
/// and rotates its receive key when due.
#[tokio::test]
async fn test_records_owed_listing_waiting_for_a_key_asks_again() {
    use crate::app::keys::KEY_REQUEST_RETRY_MS;
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    let shop = s.peer.apps()[0].cert.app_id();
    // A note opened, so a rotation comes due with time.
    s.peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "first" }),
            &[me],
        )
        .unwrap();
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    let (_, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind it" }),
            &[me],
        )
        .unwrap();
    let asked = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::FullBundleRequested))
            .count()
    };
    let waits = |events: &[AppEvent]| {
        events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey))
    };
    // The read that passes the missed item asks once.
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(asked(&report.events), 1, "{:?}", report.events);
    // The signer answers with a part that lacks the key: no request again yet.
    let no_keys = |_: &str| false;
    let epoch = s.w.dispatch.identity_doc().unwrap().data_epoch();
    for part in seal_bundle_parts(&s.w.alice, &cert, 1, epoch, &no_keys).unwrap() {
        s.w.dispatch
            .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                target_app_id: me,
                bundle: part.bundle,
                first_epoch: part.first_epoch,
                last_epoch: part.last_epoch,
            }))
            .unwrap();
    }
    let report = app.receive_known(None).await.unwrap();
    assert!(waits(&report.events), "{:?}", report.events);
    assert_eq!(asked(&report.events), 0);
    assert_eq!(handed(&s, &note.msg_id), 0);
    // Past the interval, and a day on so a rotation is due: asked again, and rotated.
    let keys = app.receive_key_numbers();
    s.w.clock.advance_ms(KEY_REQUEST_RETRY_MS.max(DAY_MS));
    let report = app.receive_known(None).await.unwrap();
    assert!(waits(&report.events), "{:?}", report.events);
    assert_eq!(asked(&report.events), 1, "{:?}", report.events);
    assert!(app.receive_key_numbers().len() > keys.len());
    assert_eq!(handed(&s, &note.msg_id), 0);
    // The second answer has the key: the next read lists, then hands the entry over.
    store_parts_for(&s, &cert);
    let report = app.receive_known(None).await.unwrap();
    assert!(!waits(&report.events), "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 1);
}

/// A `missed` item met mid-read owes a listing that waits for a key no read fetches at its
/// start, a full-bundle request being outstanding: the read fetches the bundle at the item,
/// takes the key the signer stored since, lists, and hands the entry behind it over in the
/// same read.
#[tokio::test]
async fn test_records_listing_at_a_missed_item_fetches_the_key_and_reads_on() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    let cert = app.cert().clone();
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    app.state.bundle.full_requested_ms = Some(s.w.clock.now_ms());
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    tx.put(crate::app::state::key::BUNDLE, &app.state.bundle)
        .unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    store_parts_for(&s, &cert);
    let shop = s.peer.apps()[0].cert.app_id();
    let (_, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind it" }),
            &[me],
        )
        .unwrap();
    let report = app.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1, "{:?}", report.events);
    assert!(!app.listing_owed().await.unwrap());
}

/// Records held `Unreadable` whose reopened writes together pass one commit's size: the
/// reopening owed once their key arrives must not keep every later read from the feed.
#[tokio::test]
async fn test_records_reopening_too_large_for_one_commit_keeps_reads_going() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive_and_look_up(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive_and_look_up(None).await.unwrap();
    let pad = "x".repeat(200 * 1024);
    let mut keys = Vec::new();
    for n in 0..80 {
        let target = s.target(&format!("big{n}"));
        let big = json!({ "items": ["a"], "pad": pad })
            .to_string()
            .into_bytes();
        phone.put_record(&target, &big, vec![]).await.unwrap();
        keys.push(phone.record_key(&target).unwrap());
    }
    // The records take more pages than one read's budget: reads go on while it says so.
    for _ in 0..8 {
        if !wallet.receive_and_look_up(None).await.unwrap().more {
            break;
        }
    }
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert!(held.content.value().is_none(), "held unreadable for now");
    }
    store_parts_for(&s, &wallet.cert().clone());
    let first = wallet.receive_and_look_up(None).await;
    // A note sent after the key: a read that gets to the feed takes it.
    let (seq, _) = s.w.note(wallet.app_id(), "after the key");
    let mut results = Vec::new();
    for _ in 0..3 {
        results.push(wallet.receive_and_look_up(None).await.map(|_| ()));
    }
    assert!(
        results.iter().all(Result::is_ok),
        "the first read after the key: {first:?}; later reads: {results:?}"
    );
    assert!(wallet.cursor().seq >= seq, "the feed is read on");
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
    }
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

/// A reopening of more records than one commit takes that fails after its first commit:
/// the mark stays, since only the last commit clears it, and the rest open at the next
/// try.
#[tokio::test]
async fn test_records_reopening_cut_short_keeps_the_rest_owed() {
    let s = Setup::new();
    let store = Arc::new(FailingRecordCommit {
        inner: MemoryStore::new(),
        armed: std::sync::Mutex::new(None),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let pad = "x".repeat(200 * 1024);
    let mut keys = Vec::new();
    for n in 0..80 {
        let target = s.target(&format!("big{n}"));
        let big = json!({ "items": ["a"], "pad": pad })
            .to_string()
            .into_bytes();
        phone.put_record(&target, &big, vec![]).await.unwrap();
        keys.push(phone.record_key(&target).unwrap());
    }
    wallet.receive(None).await.unwrap();
    // The key arrives; the reopening's first commit goes through and its second fails.
    *store.armed.lock().unwrap() = Some(1);
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert!(
        store.armed.lock().unwrap().is_none(),
        "the second commit failed"
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ReopeningOwed { .. })),
        "{:?}",
        report.events
    );
    wallet.receive(None).await.unwrap();
    for key in &keys {
        let held = wallet.shared_record(key).await.unwrap().unwrap();
        assert_eq!(ids(held.content.value()), vec!["a"]);
    }
    let ns = crate::store::client_namespace(&wallet.app_id());
    assert!(store.get(&ns, b"reopen").unwrap().is_none());
}

/// [`ItemsProtocol`], whose receive step reads the record `shared`: held not open for want
/// of a key, it waits for that key; open, it writes the note's own record.
struct SharedReader {
    items: ItemsProtocol,
    runs: std::sync::Mutex<usize>,
}

impl Protocol for SharedReader {
    fn name(&self) -> String {
        "sample".into()
    }

    fn has_keys(&self, scope: &str) -> bool {
        self.items.has_keys(scope)
    }

    fn sent_between_own_apps(&self, kind: &str) -> bool {
        self.items.sent_between_own_apps(kind)
    }

    fn check_scopes(
        &self,
        message: &Message,
        sender: &AppCert,
        own: &AppCert,
    ) -> Result<(), String> {
        self.items.check_scopes(message, sender, own)
    }

    fn accepts(&self, cert: &AppCert) -> Vec<String> {
        self.items.accepts(cert)
    }

    fn check_body(&self, message: &ReceivedMessage) -> Result<(), String> {
        self.items.check_body(message)
    }

    fn receive(
        &self,
        message: &ReceivedMessage,
        cx: &mut crate::app::ReceiveContext<'_>,
    ) -> Outcome {
        *self.runs.lock().unwrap() += 1;
        let shared = RecordTarget::new(items(), b"shared");
        match cx
            .record(&shared)
            .ok()
            .flatten()
            .map(|record| record.content)
        {
            Some(RecordContent::Unreadable(Unopened::KeyNotHeld { data_epoch })) => {
                Outcome::AwaitKey { data_epoch }
            }
            _ => {
                let own = RecordTarget::new(items(), message.message.msg_id.as_bytes());
                let _ = cx.put_record(&own, &value(&["seen"]), vec![]);
                Outcome::Apply(Effect::default())
            }
        }
    }

    fn resend_needed(
        &self,
        needed: &ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.resend_needed(needed)
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        self.items.missed(missed)
    }

    fn collections(&self) -> Vec<Collection> {
        vec![items()]
    }
}

/// alice's wallet on a store whose reopening commits fail, with [`SharedReader`], and a note
/// waiting for the epoch-2 key that opens the record `shared`: the wallet, its store, the
/// protocol and the note's `seq`.
async fn waiting_on_shared(s: &Setup) -> (App, Arc<FailingReopen>, Arc<SharedReader>, u64) {
    let store = Arc::new(FailingReopen {
        inner: MemoryStore::new(),
        failing: std::sync::Mutex::new(0),
    });
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        protocol.clone(),
        World::config(),
        request,
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    record_at_a_new_epoch(s, &mut wallet, &mut phone).await;
    phone
        .put_record(
            &RecordTarget::new(items(), b"shared"),
            &value(&["a"]),
            vec![],
        )
        .await
        .unwrap();
    wallet.receive_known(None).await.unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "reads shared" }),
            &[wallet.app_id()],
        )
        .unwrap();
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 1);
    assert!(wallet.stored_at(seq).is_some(), "waits for the key");
    (wallet, store, protocol, seq)
}

/// An entry waiting for a key reads a record the key opens. The key arrives in a read whose
/// reopening fails at both its tries: the entry isn't run on the record still held not
/// open. The next read reopens at its start and takes the entry there, before the feed.
#[tokio::test]
async fn test_records_waiting_entry_waits_for_an_owed_reopening() {
    let s = Setup::new();
    let (mut wallet, store, protocol, seq) = waiting_on_shared(&s).await;
    // The key comes; both tries of that read's reopening fail.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert_eq!(
        *protocol.runs.lock().unwrap(),
        1,
        "not run on a record still not open"
    );
    // The next read reopens, then takes the entry before it reads the feed.
    let from = s.log().len();
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 2);
    assert!(wallet.stored_at(seq).is_none());
    let log = s.log();
    let read = &log[from..];
    let effect = read.iter().position(|line| line.contains("/ops")).unwrap();
    // The read of a page with no items that verifies a service time before the effect is
    // sent isn't the feed's (Dispatch spec 10.1).
    let feed = read
        .iter()
        .position(|line| line.contains("/feed") && !line.ends_with("limit=0"))
        .unwrap();
    assert!(effect < feed, "{read:?}");
}

/// The same, with the next read's reopening at its start failing too: the retries there
/// pass the entry over, and it is taken at the read's end, once the reopening after the
/// page went through.
#[tokio::test]
async fn test_records_waiting_entry_passed_over_while_the_start_reopening_fails() {
    let s = Setup::new();
    let (mut wallet, store, protocol, seq) = waiting_on_shared(&s).await;
    *store.failing.lock().unwrap() = 3;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*protocol.runs.lock().unwrap(), 1);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(*store.failing.lock().unwrap(), 0);
    assert!(
        wallet.stored_at(seq).is_none(),
        "taken once the records opened"
    );
    assert_eq!(*protocol.runs.lock().unwrap(), 2);
}

/// A new entry read after the key bundle part on the same page, whose step reads a record
/// held `Unreadable` that the key opens: the reopening waits for the page's end, so the
/// step still finds the record not open and waits for a key the app now holds. Once the
/// record opens the entry is taken.
#[tokio::test]
async fn test_records_entry_after_the_key_on_its_page_is_taken_once_the_record_opens() {
    let s = Setup::new();
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(s.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let mut phone = s.join("phone").await;
    record_at_a_new_epoch(&s, &mut wallet, &mut phone).await;
    let shared = RecordTarget::new(items(), b"shared");
    phone
        .put_record(&shared, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&shared).unwrap();
    assert!(
        wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()
            .is_none(),
        "held unreadable for now"
    );
    // The key's part, then a note, both unread: one page.
    store_parts_for(&s, &wallet.cert().clone());
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "after the key" }),
            &[wallet.app_id()],
        )
        .unwrap();
    let mut events = Vec::new();
    for _ in 0..4 {
        s.w.clock.advance_ms(crate::app::MAX_CURSOR_DEFER_MS + 1);
        events.extend(wallet.receive(None).await.unwrap().events);
    }
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        vec!["a"],
        "the record opened"
    );
    assert!(
        wallet.stored_at(seq).is_none(),
        "still stored as {:?} after {} runs; {:?}",
        wallet.stored_at(seq).map(|stored| stored.reason),
        *protocol.runs.lock().unwrap(),
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::Parked { .. } | AppEvent::AwaitingKeys { .. }))
            .collect::<Vec<_>>()
    );
}

/// The same with the key taken by the step's own fetch. The wallet read `shared`, sealed
/// at a data epoch it doesn't know yet, from the Dispatch: held `Unreadable`, and no key is
/// missing for the epoch it knows, so no full bundle is asked for. The feed then shows the
/// epoch rise, then a note whose step reads `shared` and fetches the key bundle, whose part
/// the feed shows only after the note. The step runs again on the record still not open, as
/// the reopening waits for the page's end; once the record opens the entry is taken in the
/// same read.
#[tokio::test]
async fn test_records_entry_whose_own_fetch_takes_the_key_is_taken_once_the_record_opens() {
    let s = Setup::new();
    let protocol = Arc::new(SharedReader {
        items: ItemsProtocol::default(),
        runs: std::sync::Mutex::new(0),
    });
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let mut wallet = App::join(s.env(), protocol.clone(), World::config(), request)
        .await
        .unwrap();
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let shared = RecordTarget::new(items(), b"shared");
    phone
        .put_record(&shared, &value(&["a"]), vec![])
        .await
        .unwrap();
    let held = wallet.read_record(&shared).await.unwrap().unwrap();
    assert!(held.content.value().is_none(), "{:?}", held.content);
    let key = wallet.record_key(&shared).unwrap();
    let shop = s.peer.apps()[0].cert.app_id();
    let (seq, _) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "reads shared" }),
            &[wallet.app_id()],
        )
        .unwrap();
    // The wallet's part is stored after the note: the feed shows it after the note, and
    // a fetch made at the note reads it.
    store_parts_for(&s, &wallet.cert().clone());
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        vec!["a"],
        "the record opened"
    );
    assert!(
        wallet.stored_at(seq).is_none(),
        "still stored as {:?} after {} runs; {:?}",
        wallet.stored_at(seq).map(|stored| stored.reason),
        *protocol.runs.lock().unwrap(),
        report.events
    );
}

/// An alarm raised in the reopening at a read's start ends the read: nothing is handed to
/// the protocol after it, and no feed is read and nothing sent. Here a held record's proof
/// is another write's, which the reopening judges a rollback (Dispatch wire 6.2 step 2).
#[tokio::test]
async fn test_records_alarm_in_the_reopening_ends_the_read() {
    let s = Setup::new();
    let (mut wallet, store, protocol, _) = waiting_on_shared(&s).await;
    // The key comes; the reopening fails at both tries of that read, and stays owed.
    *store.failing.lock().unwrap() = 2;
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive_known(None).await.unwrap();
    assert!(
        wallet
            .reader()
            .exists(crate::app::records::REOPEN_DUE)
            .await
            .unwrap()
    );
    // `n1`, held `Unreadable`, now carries the proof of `shared`'s write.
    let n1 = crate::app::records::record_key_of(&wallet.record_key(&s.target("n1")).unwrap());
    let shared = crate::app::records::record_key_of(
        &wallet
            .record_key(&RecordTarget::new(items(), b"shared"))
            .unwrap(),
    );
    let mut held: serde_json::Value = wallet.reader().get(&n1).await.unwrap().unwrap();
    let other: serde_json::Value = wallet.reader().get(&shared).await.unwrap().unwrap();
    assert!(
        other["proof"].is_object() || other["proof"].is_string(),
        "{other}"
    );
    held["proof"] = other["proof"].clone();
    let mut tx = wallet.tx().unwrap();
    tx.put(&n1, &held).unwrap();
    wallet.commit(tx).await.unwrap();
    // A new note in the feed, whose step would run once the read reached it.
    let shop = s.peer.apps()[0].cert.app_id();
    s.peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "after the alarm" }),
            &[wallet.app_id()],
        )
        .unwrap();
    let runs = *protocol.runs.lock().unwrap();
    let from = s.log().len();
    let (error, events) = match wallet.receive_known(None).await {
        Ok(report) => (None, report.events),
        Err(error) => (Some(error), wallet.take_events()),
    };
    let alarm = events
        .iter()
        .position(|e| matches!(e, AppEvent::Alarm(Alarm::Rollback { .. })));
    assert!(alarm.is_some(), "{error:?} {events:?}");
    assert!(
        matches!(error, Some(AppError::Alarm(Alarm::Rollback { .. }))),
        "{error:?} {events:?}"
    );
    assert_eq!(
        *protocol.runs.lock().unwrap(),
        runs,
        "nothing handed over: {events:?}"
    );
    let after: Vec<&AppEvent> = events[alarm.unwrap()..]
        .iter()
        .filter(|e| {
            matches!(
                e,
                AppEvent::MessageReceived { .. }
                    | AppEvent::Unparked { .. }
                    | AppEvent::ReopeningOwed { .. }
            )
        })
        .collect();
    assert!(after.is_empty(), "{after:?}");
    let log = s.log();
    let read = &log[from..];
    assert!(
        !read
            .iter()
            .any(|line| line.contains("/ops") || line.contains("/feed")),
        "{read:?}"
    );
}

/// A reopening that keeps failing is tried at most twice a read, and once more at the
/// next read: each failed try is reported once.
#[tokio::test]
async fn test_records_failing_reopening_is_tried_twice_a_read() {
    let s = Setup::new();
    let (mut wallet, store, _, _) = waiting_on_shared(&s).await;
    *store.failing.lock().unwrap() = 100;
    store_parts_for(&s, &wallet.cert().clone());
    let owed = |events: &[AppEvent]| {
        events
            .iter()
            .filter(|e| matches!(e, AppEvent::ReopeningOwed { .. }))
            .count()
    };
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(owed(&report.events), 2, "{:?}", report.events);
    // A note, so the next read reads a page past its start.
    let shop = s.peer.apps()[0].cert.app_id();
    s.peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "another" }),
            &[wallet.app_id()],
        )
        .unwrap();
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(owed(&report.events), 2, "{:?}", report.events);
    // Outside a read it is tried again.
    wallet.fetch_key_bundle().await.unwrap();
    assert_eq!(owed(&wallet.take_events()), 1);
    // Once the store takes it, the record opens.
    *store.failing.lock().unwrap() = 0;
    wallet.receive_known(None).await.unwrap();
    assert!(
        !wallet
            .reader()
            .exists(crate::app::records::REOPEN_DUE)
            .await
            .unwrap()
    );
}

/// A record write sealed at an epoch whose key a later item of the same page brings: the
/// write is taken unreadable in the page's open writes, the key's fetch reopens what the
/// store holds, and the record must still open once the key is held.
#[tokio::test]
async fn test_records_key_on_the_same_page_as_the_unreadable_write_opens_it() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    wallet.receive(None).await.unwrap();
    s.w.next_doc(|body| body.data_epoch = 2);
    store_parts_for(&s, &phone.cert().clone());
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    // The wallet's key comes after the write, and both are read in one page.
    store_parts_for(&s, &wallet.cert().clone());
    wallet.receive(None).await.unwrap();
    assert!(
        wallet.scope_key(2, "sample-a").is_some(),
        "the key was taken"
    );
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(
        ids(held.content.value()),
        vec!["a"],
        "held {:?} with its key held",
        held.content
    );
}

#[tokio::test]
async fn test_scripted_records_condition_zero_names_only_an_absent_key() {
    // As at the service (Dispatch wire 6.3): a `record_version` condition of `{0, 0}` holds
    // only where the Dispatch holds nothing; a live record and a kept delete both fail it,
    // and the delete holds by its own version, which the app's condition names.
    use pubky_dispatch_core::ops::Condition;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let fenced = |version: RecordVersion, pubky: u8| {
        OpBatch::new().op_if(
            OpKind::DenyPut { pubky: [pubky; 32] },
            vec![Condition::RecordVersion { key, version }],
        )
    };
    wallet
        .submit_batch(fenced(RecordVersion::NONE, 7))
        .await
        .unwrap();
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    assert!(
        wallet
            .submit_batch(fenced(RecordVersion::NONE, 9))
            .await
            .is_err(),
        "live"
    );
    let deleted = wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(
        wallet
            .submit_batch(fenced(RecordVersion::NONE, 8))
            .await
            .is_err(),
        "a kept delete"
    );
    assert_eq!(
        wallet.record_condition(&key).await.unwrap(),
        Condition::RecordVersion {
            key,
            version: deleted.version
        }
    );
    wallet
        .submit_batch(fenced(deleted.version, 6))
        .await
        .unwrap();
}

#[tokio::test]
async fn test_scripted_records_deleted_key_taken_from_an_upload_is_kept() {
    // As at the service: a delete taken from a recovery upload has no chain item here to
    // stand for it, so its key stays, every reader past it or not.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .uploaded = Some(true);
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_deleted_key_doesnt_wait_for_a_revoked_app() {
    // As at the service: a revoked or departed app no longer reads or uploads, so the keys
    // it hadn't passed go once every other listed app has.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    s.w.dispatch
        .lock()
        .apps
        .get_mut(&phone.app_id())
        .unwrap()
        .departed = true;
    // The Dispatch judges at a cursor move: the wallet's next write gives it one.
    wallet
        .put_record(&s.target("n2"), &value(&["b"]), vec![])
        .await
        .unwrap();
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_refused_delete_is_written_over_after_a_forget() {
    // The signer removes the wallet, distrusted from an hour ago, while the Dispatch still
    // takes its delete: the phone refuses the delete and follows its version, so its next
    // write builds on it and puts back what it trusts (Dispatch spec 8.2). The phone is the
    // only app the Dispatch waits for, so once it reads past the delete the key may be
    // forgotten; the phone's write must still be taken.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    read_on(&mut phone).await;
    let me = wallet.app_id();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.apps.retain(|app| app.app_id != me);
                body.removed.push(RemovedApp {
                    app_id: me,
                    distrust_from: START - HOUR,
                })
            })
            .unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(matches!(
        phone.refresh_identity().await.unwrap(),
        IdentityRefresh::Newer { .. }
    ));
    s.w.dispatch.deliver_identity(&doc).unwrap();
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    assert!(
        !held.not_taken,
        "a write naming its writer is flagged instead"
    );
    // Its write names the delete; once the Dispatch forgot it, that write is refused with
    // nothing current, and the next one creates the record.
    let forgotten = !held_at_dispatch(&s, &key);
    let mut written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    if forgotten {
        assert_eq!(
            written.as_ref().err().and_then(AppError::code),
            Some(ErrorCode::Conflict),
            "{written:?}"
        );
        written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    }
    assert!(written.is_ok(), "forgotten: {forgotten}; {written:?}");
}

#[tokio::test]
async fn test_scripted_records_delete_flagged_as_a_regression_is_written_over_after_a_forget() {
    // A delete the protocol finds goes back on what the phone has seen: the phone keeps the
    // record and follows the delete's version, so its next write names that delete. Once
    // both readers have passed it and the Dispatch forgot the key, that write is refused with
    // nothing current, and the phone's next write creates the record.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    read_on(&mut phone).await;
    s.protocol
        .deletes_regress
        .store(true, std::sync::atomic::Ordering::SeqCst);
    wallet.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut phone).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(held.flagged);
    read_on(&mut wallet).await;
    assert!(
        !held_at_dispatch(&s, &key),
        "both readers passed the delete"
    );
    let refused = phone.put_record(&target, &value(&["a"]), vec![]).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
    let written = phone.put_record(&target, &value(&["a"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
    assert_eq!(
        ids(written.unwrap().content.value()),
        vec!["a"],
        "the phone put back what it trusts"
    );
}

#[tokio::test]
async fn test_scripted_records_deleted_key_waits_for_a_listed_app_not_registered() {
    // As at the service: an app the held `identity.json` lists that hasn't registered here
    // yet holds every key, so the readers that have passed the delete free nothing.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let _later = s.approve(&app_keys("later"), &ALL_PERMISSIONS);
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(
        held_at_dispatch(&s, &key),
        "the listed app hasn't registered"
    );
}

#[tokio::test]
async fn test_scripted_records_deleted_key_doesnt_wait_for_a_kept_app_id() {
    // As at the service: an App ID kept for good (revoked) isn't waited for, though the held
    // `identity.json` still lists it.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    assert!(held_at_dispatch(&s, &key), "the phone hasn't passed it");
    s.w.dispatch.lock().kept_app_ids.push(phone.app_id());
    wallet
        .put_record(&s.target("n2"), &value(&["b"]), vec![])
        .await
        .unwrap();
    read_on(&mut wallet).await;
    assert!(!held_at_dispatch(&s, &key));
}

#[tokio::test]
async fn test_scripted_records_condition_on_a_forgotten_delete_is_refused_once() {
    use pubky_dispatch_core::ops::Condition;
    // The app's condition on a record it holds as deleted names the delete, which holds
    // while the Dispatch keeps it (Dispatch wire 6.3, spec 10.3). Once the Dispatch forgets the
    // key the condition fails with `{0, 0}` current: the app takes the key as absent, so
    // the protocol's next condition holds, with no refusal for good.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    let fenced = |condition: Condition, pubky: u8| {
        OpBatch::new().op_if(OpKind::DenyPut { pubky: [pubky; 32] }, vec![condition])
    };
    let condition = wallet.record_condition(&key).await.unwrap();
    let Condition::RecordVersion { version, .. } = condition else {
        panic!("{condition:?}")
    };
    assert!(!version.is_none(), "the delete is named by its version");
    wallet.submit_batch(fenced(condition, 8)).await.unwrap();
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    let refused = wallet.submit_batch(fenced(condition, 9)).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
    let absent = wallet.record_condition(&key).await.unwrap();
    assert_eq!(
        absent,
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    wallet.submit_batch(fenced(absent, 10)).await.unwrap();
}

#[tokio::test]
async fn test_records_read_finding_a_delete_forgotten_lets_the_next_write_create() {
    // A read answered `404` over a held delete takes the key as forgotten, so the next
    // write creates the record at once rather than naming the delete and being refused
    // (Dispatch spec 10.3).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    wallet.read_record(&target).await.unwrap();
    let created = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(created.is_ok(), "{created:?}");
}

/// The key was absent both before the create and after the service forgot its delete.
/// Only the latter head covers the application's intervening observations.
#[tokio::test]
async fn test_records_hosted_absence_covers_the_write_the_wallet_follows() {
    Box::pin(async {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("shared");
        let before = s.w.dispatch.seq();
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                record: None,
                reason: KeptReason::NotFound
            }
        ));
        let first = wallet
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        phone.read_record(&target).await.unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        s.protocol
            .refuses_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        read_on(&mut wallet).await;
        read_on(&mut phone).await;
        assert!(!held_at_dispatch(&s, &first.key));
        let held = wallet.shared_record(&first.key).await.unwrap().unwrap();
        assert_eq!(held.content, first.content);
        assert!(held.flagged);

        // The hosted absence at the earlier genuine chain head predates this key's
        // creation. It cannot describe the currently followed write or clear it.
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(before),
            forked: false,
        });
        assert_eq!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                record: Some(held.clone()),
                reason: KeptReason::Inconclusive
            }
        );
        let id = wallet.app_id();
        drop(wallet);
        let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert_eq!(wallet.shared_record(&first.key).await.unwrap(), Some(held));

        // Both readers passed the actual delete. The current hosted answer now covers
        // it, and an ordinary new write uses the absent base.
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept {
                reason: KeptReason::NotFound,
                ..
            }
        ));
        let written = wallet
            .put_record(&target, &value(&["a", "b"]), vec![])
            .await
            .unwrap();
        assert_eq!(ids(written.content.value()), ["a", "b"]);
    })
    .await;
}

#[tokio::test]
async fn test_records_not_hosted_read_over_a_held_delete_marks_nothing_gone() {
    // The `404` saying the Dispatch doesn't host the identity says nothing of the record
    // (Dispatch spec 12.7 step 5): over a held delete the Dispatch still keeps, the next write
    // names that delete, as before the read, rather than creating at `{0, 0}`.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    assert!(held_at_dispatch(&s, &key), "kept");
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let read = wallet.read_record_fresh(&target).await;
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                reason: KeptReason::Unreachable(_),
                ..
            })
        ),
        "{read:?}"
    );
    let written = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
    // A `404` at an account the Dispatch hosts does mark the delete gone: the next write
    // creates, and the Dispatch, which still keeps the delete, refuses it.
    wallet.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    wallet.read_record_fresh(&target).await.unwrap();
    let refused = wallet.put_record(&target, &value(&["c"]), vec![]).await;
    assert_eq!(
        refused.as_ref().err().and_then(AppError::code),
        Some(ErrorCode::Conflict),
        "{refused:?}"
    );
}

#[tokio::test]
async fn test_records_write_followed_after_a_forgotten_delete_is_named() {
    // The wallet's delete is forgotten, and a read marks it so. The phone then creates the
    // record without what the wallet saw, which the wallet follows rather than takes
    // (Dispatch spec 8.2): the next write names that create, not the absence before it.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    wallet.read_record(&target).await.unwrap();
    let created = put_over_a_forgotten_delete(&mut phone, &target, &value(&["p"])).await;
    read_on(&mut wallet).await;
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().flagged);
    let written = wallet
        .put_record(&target, &value(&["a", "w"]), vec![])
        .await;
    assert!(written.is_ok(), "{written:?}");
    let at_dispatch =
        s.w.dispatch
            .lock()
            .shared
            .records
            .get(&key)
            .cloned()
            .unwrap();
    assert!(at_dispatch.state.version > created.version);
}

#[tokio::test]
async fn test_records_view_of_the_held_delete_after_a_404_is_named() {
    // A `404` marks the held delete forgotten; a later view shows the Dispatch holding that
    // very delete, as a new service does once the delete is uploaded to it (Dispatch spec
    // 12.6). The mark goes, and the next write names the delete.
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    s.w.dispatch.fail_next(Fault::Error {
        path: format!("records/{}", pubky_dispatch_core::enc::b64(&key)),
        code: ErrorCode::NotFound,
        current: json!(null),
    });
    wallet.read_record(&target).await.unwrap();
    wallet.read_record(&target).await.unwrap();
    let written = wallet.put_record(&target, &value(&["b"]), vec![]).await;
    assert!(written.is_ok(), "{written:?}");
}

#[tokio::test]
async fn test_records_update_returns_the_conflict_when_a_delete_lands() {
    // A try built on nothing, on a value or on an earlier delete never turns into a create
    // over a delete that came since: the call returns the conflict, and `change` isn't asked
    // again (Dispatch spec 10.3).
    let live = RecordContent::Value(value(&["a"]));
    for start in [None, Some(live), Some(RecordContent::Deleted)] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("n1");
        let key = wallet.record_key(&target).unwrap();
        if start.is_some() {
            let written = wallet.put_record(&target, &value(&["a"]), vec![]).await;
            written.unwrap();
        }
        if start == Some(RecordContent::Deleted) {
            wallet.delete_record(&target, vec![]).await.unwrap();
        }
        let held = wallet.shared_record(&key).await.unwrap();
        assert_eq!(held.map(|held| held.content), start);
        read_on(&mut phone).await;
        let written = phone.put_record(&target, &value(&["a", "c"]), vec![]).await;
        written.unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        let mut asked = Vec::new();
        let updated = wallet
            .update_record(&target, vec![], |current| {
                asked.push(current.map(<[u8]>::to_vec));
                Some(value(&["a", "b"]))
            })
            .await;
        assert_eq!(
            updated.as_ref().err().and_then(AppError::code),
            Some(ErrorCode::Conflict),
            "{start:?}: {updated:?}"
        );
        let built_on = match &start {
            Some(RecordContent::Value(value)) => Some(value.clone()),
            _ => None,
        };
        assert_eq!(asked, vec![built_on], "asked once, on {start:?}");
        let held = wallet.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(held.content, RecordContent::Deleted, "{start:?}");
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
    use std::sync::atomic::Ordering::SeqCst;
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

#[tokio::test]
async fn test_record_deletion_observes_the_signed_source_and_passes_its_cursor() {
    let s = Setup::new();
    let mut original = value(&["trusted"]);
    original.resize(200 * 1024, b' ');
    let (writer, mut reader, target, hash, ver) = unread_deletion(&s, &original).await;
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["writer"], json!(writer.app_id()));
    assert_eq!(receipts[0]["version"], json!([ver.generation, ver.version]));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert_eq!(
        receipts[0]["seen"].as_str().unwrap().as_bytes(),
        value(&["trusted"])
    );
    assert!(receipts[0]["page"].as_u64().is_some());
    assert!(receipts[0]["policy"].as_bool().unwrap());
    assert_eq!(receipts[0]["dated"], true);
    reader.flush_cursor().await.unwrap();
    assert!(reader.service_cursor().seq >= ver.version);
    reader.read_record(&target).await.unwrap();
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    assert!(reader.state.deletions.is_empty());
}

#[derive(Clone, Copy)]
enum DeletionInstall {
    Original,
    Fresh,
    OlderInPlace,
}

async fn resume_deletion(install: DeletionInstall) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let original = value(&["first"]);
    let (mut writer, mut reader, target, hash, _) = unread_deletion(&s, &original).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.observation_unavailable.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.deletions.len(), 1);
    assert!(deletion_receipts(&reader).await.is_empty());
    let successor = value(&["first", "next"]);
    writer
        .put_record(&target, &successor, vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    assert_ne!(
        reader
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(successor.as_slice())
    );
    let mut restored = match install {
        DeletionInstall::Original => App::load(
            s.env(),
            s.protocol.clone(),
            World::config(),
            reader.app_id(),
        )
        .await
        .unwrap(),
        DeletionInstall::Fresh => {
            let backup = reader.backup_layered().await.unwrap();
            Box::pin(App::restore(
                s.env_on(Arc::new(MemoryStore::new())),
                s.protocol.clone(),
                World::config(),
                &backup,
            ))
            .await
            .unwrap()
        }
        DeletionInstall::OlderInPlace => Box::pin(App::restore(
            s.env(),
            s.protocol.clone(),
            World::config(),
            &older,
        ))
        .await
        .unwrap(),
    };
    assert_eq!(restored.state.deletions.len(), 1);
    s.protocol.observation_unavailable.store(false, SeqCst);
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    read_on(&mut restored).await;
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert!(restored.state.deletions.is_empty());
    assert_eq!(
        restored
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(successor.as_slice())
    );
}

#[tokio::test]
async fn test_record_deletion_layered_receipt_survives_a_fresh_read_of_the_same_delete() {
    let s = Setup::new();
    let original = value(&["issued"]);
    let (_writer, mut reader, target, _, _) = unread_deletion(&s, &original).await;
    read_on(&mut reader).await;
    let saved = deletion_receipts(&reader).await;
    assert_eq!(saved.len(), 1);
    let backup = reader.backup_layered().await.unwrap();
    let mut restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    let current = restored.read_record(&target).await.unwrap().unwrap();
    assert_eq!(current.content, RecordContent::Deleted);
    assert_eq!(deletion_receipts(&restored).await, saved);
}

#[tokio::test]
async fn test_record_deletion_restore_reads_the_existing_installation_without_the_feed() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("issued");
    let source = value(&["issued"]);
    let older = reader.backup_layered().await.unwrap();
    let written = writer.put_record(&target, &source, vec![]).await.unwrap();
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.content.value(), Some(source.as_slice()));
    let foreign_store = Arc::new(MemoryStore::new());
    let mut tablet = Box::pin(App::join(
        s.env_on(foreign_store.clone()),
        s.protocol.clone(),
        World::config(),
        s.approve(&app_keys("tablet"), &ALL_PERMISSIONS),
    ))
    .await
    .unwrap();
    assert_eq!(
        tablet.read_record(&target).await.unwrap().unwrap().content,
        held.content
    );
    writer.delete_record(&target, vec![]).await.unwrap();
    writer
        .put_record(&target, &value(&["successor"]), vec![])
        .await
        .unwrap();
    s.protocol.read_previous.store(true, SeqCst);
    s.protocol.previous_must_be_empty.store(true, SeqCst);
    reader.backup().await.unwrap();
    reader.backup_layered().await.unwrap();
    let fresh = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    assert!(
        fresh
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
    let different = Box::pin(App::restore(
        s.env_on(foreign_store),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    assert!(
        different
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(
        tablet
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content,
        held.content
    );
    assert_eq!(s.protocol.previous_read_count.load(SeqCst), 0);
    s.protocol.previous_must_be_empty.store(false, SeqCst);
    let restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    let preserved: serde_json::Value = serde_json::from_slice(
        &restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        preserved,
        json!({"value":source, "writer":writer.app_id(), "version":[written.version.generation,written.version.version],
        "authenticated":held.authenticated,"divergent":held.divergent,"doubtful":held.doubtful})
    );
    assert!(
        restored
            .shared_record(&written.key)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_record_deletion_restore_preserves_an_unproved_version_on_an_open_signed_value() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let backup = reader.backup_layered().await.unwrap();
    let target = s.target("record");
    let source = value(&["issued"]);
    let written = writer.put_record(&target, &source, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert!(!held.authenticated);
    assert_eq!(held.content.value(), Some(source.as_slice()));
    s.protocol.read_previous.store(true, SeqCst);
    let restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    let prior: serde_json::Value = serde_json::from_slice(
        &restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(prior["authenticated"], false);
    assert_eq!(prior["value"], json!(source));
}

#[tokio::test]
async fn test_record_deletion_restore_refuses_content_changed_after_the_signed_write() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let backup = reader.backup_layered().await.unwrap();
    let target = s.target("issued");
    let written = writer
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap();
    reader.read_record(&target).await.unwrap();
    let record_key = crate::app::records::record_key_of(&written.key);
    let mut stored: serde_json::Value = reader.reader().get(&record_key).await.unwrap().unwrap();
    stored["content"] = serde_json::to_value(RecordContent::Value(value(&["other"]))).unwrap();
    let mut edit = reader.tx().unwrap();
    edit.put(&record_key, &stored).unwrap();
    reader.commit(edit).await.unwrap();
    s.protocol.read_previous.store(true, SeqCst);
    let refused = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await;
    assert!(matches!(refused, Err(AppError::InvalidData(_))));
    assert_eq!(
        reader
            .reader()
            .get::<serde_json::Value>(&record_key)
            .await
            .unwrap(),
        Some(stored)
    );
    assert!(
        reader
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
}

async fn scope_of_previous_record(selected_wider: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let broad = &["sample-a", "sample-c"][..];
    let narrow = &["sample-c"][..];
    let mut reader = join_scoped(&s, "phone", if selected_wider { broad } else { narrow }).await;
    let older = reader.backup_layered().await.unwrap();
    let target = s.target("private");
    let written = writer
        .put_record(&target, &value(&["private"]), vec![])
        .await
        .unwrap();
    if selected_wider {
        reader.read_record(&target).await.unwrap();
    }
    reader.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(HOUR);
    let earlier = reader.cert().clone();
    let renewed = renewed_cert(&s, "phone", if selected_wider { narrow } else { broad });
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    if selected_wider {
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    }
    reader.receive_known(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    if !selected_wider {
        store_parts_for(&s, &renewed);
        reader.receive_known(None).await.unwrap();
        reader.read_record(&target).await.unwrap();
    }
    assert_eq!(
        reader
            .shared_record(&written.key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value(),
        Some(value(&["private"]).as_slice())
    );
    s.protocol.read_previous.store(true, SeqCst);
    s.protocol.previous_must_be_empty.store(true, SeqCst);
    let restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    assert!(
        restored
            .protocol_get("sample", &written.key)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_record_deletion_restore_checks_the_selected_certificate_read_scope() {
    Box::pin(scope_of_previous_record(false)).await;
}
#[tokio::test]
async fn test_record_deletion_restore_checks_the_installed_certificate_read_scope() {
    Box::pin(scope_of_previous_record(true)).await;
}

#[tokio::test]
async fn test_record_deletion_earlier_layer_can_observe_the_current_delete_again() {
    let s = Setup::new();
    let (_writer, mut reader, target, hash, _) = unread_deletion(&s, &value(&["issued"])).await;
    let older = reader.backup_layered().await.unwrap();
    read_on(&mut reader).await;
    assert_eq!(deletion_receipts(&reader).await.len(), 1);
    let mut restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &older,
    ))
    .await
    .unwrap();
    assert!(deletion_receipts(&restored).await.is_empty());
    restored.refresh_identity().await.unwrap();
    restored.read_record(&target).await.unwrap();
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert!(receipts[0]["value"].is_null());
    assert_eq!(receipts[0]["policy"], false);
}

#[tokio::test]
async fn test_record_deletion_owner_keeps_an_issued_receipt_when_installing_an_earlier_layer() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (mut writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["issued"])).await;
    let older = reader.backup_layered().await.unwrap();
    read_on(&mut reader).await;
    let saved = deletion_receipts(&reader).await;
    assert_eq!(saved.len(), 1);
    writer
        .put_record(&target, &value(&["issued", "renewed"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    assert!(reader.state.deletion_receipts.is_empty());
    s.protocol.keep_receipts.store(true, SeqCst);
    for (env, expect) in [
        (s.env_on(Arc::new(MemoryStore::new())), false),
        (s.env(), true),
    ] {
        let mut restored = Box::pin(App::restore(
            env,
            s.protocol.clone(),
            World::config(),
            &older,
        ))
        .await
        .unwrap();
        restored.refresh_identity().await.unwrap();
        assert_eq!(
            restored
                .read_record(&target)
                .await
                .unwrap()
                .unwrap()
                .content
                .value(),
            Some(value(&["issued", "renewed"]).as_slice())
        );
        assert_eq!(
            deletion_receipts(&restored).await,
            if expect { saved.clone() } else { vec![] }
        );
    }
}

#[tokio::test]
async fn test_record_deletion_next_delete_has_its_own_receipt_and_hosted_absence_retires_it() {
    let s = Setup::new();
    let (mut writer, mut reader, target, first, _) = unread_deletion(&s, &value(&["issued"])).await;
    read_on(&mut reader).await;
    assert_eq!(reader.state.deletion_receipts.len(), 1);
    writer
        .put_record(&target, &value(&["issued", "another"]), vec![])
        .await
        .unwrap();
    reader.read_record(&target).await.unwrap();
    assert!(reader.state.deletion_receipts.is_empty());
    let key = writer.delete_record(&target, vec![]).await.unwrap().key;
    reader.read_record(&target).await.unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 2);
    assert_ne!(receipts[1]["hash"], json!(first));
    assert_eq!(reader.state.deletion_receipts.len(), 1);
    s.w.dispatch.lock().shared.records.remove(&key);
    reader.read_record(&target).await.unwrap();
    assert!(reader.state.deletion_receipts.is_empty());
    assert_eq!(deletion_receipts(&reader).await, receipts);
}

#[tokio::test]
async fn test_record_deletion_large_owner_write_keeps_the_original_observation() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (_, mut reader, _, hash, _) = unread_deletion(&s, &value(&["issued"])).await;
    s.protocol.large_receipt.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.deletions.len(), 1);
    assert!(
        reader
            .protocol_get("sample", b"oversize")
            .await
            .unwrap()
            .is_none()
    );
    s.protocol.large_receipt.store(false, SeqCst);
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert!(reader.state.deletions.is_empty());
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
    use std::sync::atomic::Ordering::SeqCst;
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

#[tokio::test]
async fn test_record_deletion_zero_base_leaves_only_that_observation_behind() {
    let s = Setup::new();
    let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["live"])).await;
    s.protocol
        .observation_unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    read_on(&mut reader).await;
    let mut backup = reader.backup_layered().await.unwrap();
    let valid = backup.deletions[0].id();
    let mut old = backup.deletions[0].clone();
    let mut body = SignedOp::peek(&old.operation).unwrap().body().clone();
    let OpKind::RecordPut(put) = &mut body.kind else {
        panic!("expected a record");
    };
    put.expected_version = RecordVersion::NONE;
    assert!(!put.policy.has_operation_scopes());
    let signed = SignedOp::sign(&writer.state.keys, body).unwrap();
    old.operation = signed.signed().clone();
    old.delete.item_hash = signed.item_hash().unwrap();
    old.proof = None;
    backup.deletions.push(old.clone());
    let mut tx = reader.tx().unwrap();
    tx.put(&old.store_key(), &old).unwrap();
    reader.commit(tx).await.unwrap();
    let id = reader.app_id();
    drop(reader);
    let loaded = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    for mut app in [loaded, restored] {
        assert_eq!(app.state.deletions.keys().collect::<Vec<_>>(), [&valid]);
        assert!(
            app.take_events()
                .iter()
                .any(|event| matches!(event, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
        );
    }
}

#[tokio::test]
async fn test_pause_before_a_put_back_is_kept_after_a_load() {
    use std::sync::atomic::Ordering::SeqCst;
    let (s, _writer, reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let me = reader.app_id();
    let ns = crate::store::client_namespace(&me);
    let hold = reader.state.put_backs.values().next().unwrap().store_key();
    let kept = s.w.store.get(&ns, hold.as_bytes()).unwrap();
    assert!(kept.is_some());
    other_copy_of("phone", &s.w.dispatch, &reader.cert().clone(), 1);
    drop(reader);
    let mut app = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    let applied = s.w.dispatch.applied().len();
    assert!(app.receive(None).await.unwrap().stopped);
    assert_eq!(app.pause().map(|pause| pause.n), Some(1));
    assert_eq!(s.w.dispatch.applied().len(), applied);
    // Nothing of the try was noted as sent.
    assert_eq!(s.w.store.get(&ns, hold.as_bytes()).unwrap(), kept);
}

#[tokio::test]
async fn test_record_deletion_disqualified_hold_preserves_its_sent_replacement() {
    use std::sync::atomic::Ordering::SeqCst;
    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive(None).await;
    let backup = reader.backup_layered().await.unwrap();
    let hold = &backup.put_backs[0];
    assert!(hold.cursor_generation.is_some());
    let seq = hold.observation.seq;
    let pending = hold.pending.as_ref().unwrap();
    assert!(pending.kept_ms.is_some());
    let batch = crate::client::Batch::from_body(pending.body.clone())
        .unwrap()
        .id()
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    let id = reader.app_id();
    drop(reader);
    let mut fresh = backup.clone();
    fresh.own_doc = removed.signed().clone();
    let restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &fresh,
    ))
    .await
    .unwrap();
    let loaded = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let in_place = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    for mut app in [restored, loaded, in_place] {
        assert_eq!(app.take_events().iter().filter(|e| matches!(e, AppEvent::KeptBatchDropped { batch_id, .. } if *batch_id == batch)).count(), 1);
        assert_eq!(app.app_id(), id);
        assert!(app.state.put_backs.is_empty());
        assert!(app.state.cursor.sent >= seq);
        assert!(matches!(
            app.kept_batch(batch).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }
}

async fn assert_released_skipped_replacement_end_is_restored_once(expired: bool) {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = older.put_backs[0].observation.clone();
    let pending = older.put_backs[0].pending.as_ref().unwrap();
    let batch_id = crate::client::Batch::from_body(pending.body.clone())
        .unwrap()
        .id()
        .unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &observation.key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    if expired {
        s.w.clock.advance_ms(31 * DAY_MS);
        reader.prune_kept_ends().await.unwrap();
        assert_eq!(reader.kept_batch(batch_id).await.unwrap(), None);
    }
    drop(reader);

    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    if !expired {
        store.fail_duplicate_put_once(
            format!("kb/{}", pubky_dispatch_core::enc::b64(&batch_id)).as_bytes(),
        );
    }
    let mut restored = App::restore(s.env_on(store), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let drops = restored
        .unacknowledged_events_for("sample")
        .await
        .unwrap()
        .iter()
        .filter(|event| {
            matches!(event, AppEvent::KeptBatchDropped { batch_id: id, .. } if *id == batch_id)
        })
        .count();
    assert_eq!(drops, 1);
    let status = restored.kept_batch(batch_id).await.unwrap();
    if expired {
        assert_eq!(status, None);
    } else {
        assert!(matches!(
            status,
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }
}

#[tokio::test]
async fn test_record_put_back_released_skipped_hold_restores_retained_end_once() {
    assert_released_skipped_replacement_end_is_restored_once(false).await;
}

#[tokio::test]
async fn test_record_put_back_released_skipped_hold_restores_expired_end_once() {
    assert_released_skipped_replacement_end_is_restored_once(true).await;
}

#[tokio::test]
async fn test_record_deletion_restore_leaves_distrusted_work_behind() {
    for hold in [false, true] {
        let (s, writer, mut reader, backup) = Box::pin(scoped_deletion_backup(hold)).await;
        let removed = remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        let mut fresh = backup.clone();
        fresh.own_doc = removed.signed().clone();
        let mut undated = backup.clone();
        let observed = if hold {
            &mut undated.put_backs[0].observation
        } else {
            &mut undated.deletions[0]
        };
        observed.proof = None;
        observed.written_at_ms = None;
        for (env, copy) in [
            (s.env_on(Arc::new(MemoryStore::new())), &fresh),
            (s.env(), &undated),
        ] {
            let mut restored =
                Box::pin(App::restore(env, s.protocol.clone(), World::config(), copy))
                    .await
                    .unwrap();
            assert_eq!(restored.app_id(), reader.app_id());
            assert!(restored.state.deletions.is_empty());
            assert!(restored.state.put_backs.is_empty());
            if hold {
                assert_eq!(
                    restored.protocol_get("sample", b"prepared").await.unwrap(),
                    Some(backup.put_backs[0].observation.delete.item_hash.to_vec()),
                );
            }
            assert!(
                restored
                    .take_events()
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_deletion_retry_rechecks_the_scoped_delete_after_removal() {
    use std::sync::atomic::Ordering::SeqCst;
    let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(false)).await;
    remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    let calls = s.protocol.deletion_calls.load(SeqCst);
    reader
        .retry_deletions(&reader.begin_budget())
        .await
        .unwrap();
    assert_eq!(s.protocol.deletion_calls.load(SeqCst), calls);
    assert!(reader.state.deletions.is_empty());
    assert!(
        reader
            .take_events()
            .iter()
            .any(|event| matches!(event, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
    );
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

async fn removed_uniform_deletion(restore: bool) {
    use std::sync::atomic::Ordering::SeqCst;
    let at = START + HOUR;
    for (until, distrust_from, counts) in [
        (at + 1, at, true),
        (at, at + 1, false),
        (at + 1, at - 1, false),
    ] {
        let s = Setup::new();
        s.w.clock.set_ms(at);
        let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["issued"])).await;
        s.protocol.observation_unavailable.store(true, SeqCst);
        read_on(&mut reader).await;
        let mut backup = reader.backup_layered().await.unwrap();
        let observed = &backup.deletions[0];
        assert!(!observed.put().unwrap().policy.has_operation_scopes());
        assert!(observed.time_proved && observed.proof.is_some());
        assert_eq!(observed.written_at_ms, Some(at));
        let doc = remove_with_closure(&s, writer.cert(), until, distrust_from);
        let calls = s.protocol.deletion_calls.load(SeqCst);
        s.protocol.observation_unavailable.store(false, SeqCst);
        if restore {
            backup.own_doc = doc.signed().clone();
            reader = Box::pin(App::restore(
                s.env_on(Arc::new(MemoryStore::new())),
                s.protocol.clone(),
                World::config(),
                &backup,
            ))
            .await
            .unwrap();
            assert_eq!(reader.state.deletions.len(), usize::from(counts));
            reader.refresh_identity().await.unwrap();
            read_on(&mut reader).await;
            read_on(&mut reader).await;
        } else {
            reader.refresh_identity().await.unwrap();
            reader
                .retry_deletions(&reader.begin_budget())
                .await
                .unwrap();
        }
        assert_eq!(
            s.protocol.deletion_calls.load(SeqCst) - calls,
            usize::from(counts)
        );
        let receipts = deletion_receipts(&reader).await;
        assert_eq!(receipts.len(), usize::from(counts));
        if counts {
            assert_eq!(
                receipts[0]["value"].as_str().unwrap().as_bytes(),
                value(&["issued"])
            );
        }
        assert!(reader.state.deletions.is_empty());
    }
}

#[tokio::test]
async fn test_deletion_restore_checks_removed_writer_cutoffs() {
    Box::pin(removed_uniform_deletion(true)).await;
}

#[tokio::test]
async fn test_deletion_retry_checks_removed_writer_cutoffs() {
    Box::pin(removed_uniform_deletion(false)).await;
}

#[tokio::test]
async fn test_deletion_omits_a_removed_predecessor_at_its_closure() {
    use crate::app::deletion;
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut source = s.join("wallet").await;
    let mut writer = s.join("tablet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("item");
    let prior = source
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap();
    writer.read_record_fresh(&target).await.unwrap();
    let backup = Box::pin(observe_deletion(
        &s,
        &mut writer,
        &mut reader,
        &target,
        false,
    ))
    .await;
    let observed = &backup.deletions[0];
    let id = observed.id();
    let at = prior.written_at_ms.unwrap();
    assert_eq!(
        observed.predecessor.as_ref().unwrap().written_at_ms,
        Some(at)
    );
    let doc = remove_with_closure(&s, source.cert(), at, at + HOUR);
    reader.refresh_identity().await.unwrap();
    for local in [
        deletion::Observations::new(),
        reader.state.deletions.clone(),
    ] {
        let naming = s.w.alice.naming_key();
        let grants =
            deletion::RestoreGrants::new(&doc, &naming, local.values(), backup.deletions.iter())
                .unwrap();
        let (restored, _) =
            deletion::restore(local, &backup.deletions, &reader.protocols, &grants).unwrap();
        assert!(restored[&id].predecessor.is_none());
    }
    s.protocol.observation_unavailable.store(false, SeqCst);
    reader
        .retry_deletions(&reader.begin_budget())
        .await
        .unwrap();
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
    assert_eq!(receipts[0]["policy"], false);
}

#[tokio::test]
async fn test_rule_put_back_hold_dated_outside() {
    use std::sync::atomic::Ordering::SeqCst;
    for removed in [false, true] {
        let (s, writer, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
        let hold = reader.state.put_backs.values().next().unwrap().clone();
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        if removed {
            remove_app(&s, writer.app_id());
            reader.refresh_identity().await.unwrap();
        }
        let before = s.log().len();
        let id = hold.observation.id();
        Box::pin(reader.try_put_back(hold)).await.unwrap();
        let submissions = s
            .log()
            .into_iter()
            .skip(before)
            .filter(|r| r.starts_with("POST ") && r.ends_with("/ops"))
            .count();
        assert_eq!(submissions, usize::from(!removed));
        assert!(!reader.state.put_backs.contains_key(&id));
        if removed {
            assert!(
                reader
                    .take_events()
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_deletion_listed_app_closed_until_applies_to_uniform_policy() {
    use std::sync::atomic::Ordering::SeqCst;
    let at = START + HOUR;
    for restore in [true, false] {
        for (until, counts) in [(at + 1, true), (at, false)] {
            let s = Setup::new();
            s.w.clock.set_ms(at);
            let (writer, mut reader, _, _, _) = unread_deletion(&s, &value(&["issued"])).await;
            s.protocol.observation_unavailable.store(true, SeqCst);
            read_on(&mut reader).await;
            let mut backup = reader.backup_layered().await.unwrap();
            let observed = &backup.deletions[0];
            assert!(!observed.put().unwrap().policy.has_operation_scopes());
            assert!(observed.time_proved && observed.proof.is_some());
            assert_eq!(observed.written_at_ms, Some(at));
            let old_cert = writer.cert().clone();
            let renewed_cert =
                issue_cert(&s.w.alice, &writer.state.keys, &AppSpec::default(), at + 10).unwrap();
            let doc =
                s.w.next_doc(|body| list_renewal(body, &old_cert, &renewed_cert, Some(until)));
            let calls = s.protocol.deletion_calls.load(SeqCst);
            s.protocol.observation_unavailable.store(false, SeqCst);
            if restore {
                backup.own_doc = doc.signed().clone();
                reader = Box::pin(App::restore(
                    s.env_on(Arc::new(MemoryStore::new())),
                    s.protocol.clone(),
                    World::config(),
                    &backup,
                ))
                .await
                .unwrap();
                assert_eq!(reader.state.deletions.len(), usize::from(counts));
                reader.refresh_identity().await.unwrap();
                read_on(&mut reader).await;
                read_on(&mut reader).await;
            } else {
                reader.refresh_identity().await.unwrap();
                reader
                    .retry_deletions(&reader.begin_budget())
                    .await
                    .unwrap();
            }
            assert_eq!(
                s.protocol.deletion_calls.load(SeqCst) - calls,
                usize::from(counts)
            );
            assert!(reader.state.deletions.is_empty());
        }
    }
}

#[tokio::test]
async fn test_put_back_rechecks_original_delete_before_notifying_successor() {
    use std::sync::atomic::Ordering::SeqCst;
    for revoked in [false, true] {
        let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
        let _ = Box::pin(observe_deletion(
            &s,
            &mut writer,
            &mut reader,
            &target,
            true,
        ))
        .await;
        let mut third = join_scoped(&s, "desktop", &["sample-a", "sample-c"]).await;
        let _ = third.read_record_fresh(&target).await.unwrap();
        let hold = reader.state.put_backs.values().next().unwrap().clone();
        let id = hold.observation.id();
        let key = hold.observation.key;
        // Another current app writes a qualifying successor over the delete.
        third
            .put_record(&target, &value(&["original"]), vec![])
            .await
            .unwrap();
        if revoked {
            remove_app(&s, writer.app_id());
            reader.refresh_identity().await.unwrap();
        }
        let calls_before = s.protocol.successor_calls.load(SeqCst);
        let read = reader.read_record(&target).await.unwrap();
        assert!(read.is_some());
        assert!(!reader.state.put_backs.contains_key(&id));
        assert_eq!(
            s.protocol.successor_calls.load(SeqCst) - calls_before,
            usize::from(!revoked),
            "key={key:?}"
        );
        if revoked {
            assert!(
                reader
                    .take_events()
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_bare_feed_stub_dates_retained_deletion_and_rechecks_grant() {
    use std::sync::atomic::Ordering::SeqCst;
    let at = START + HOUR;
    for (until, counts) in [(at + 1, true), (at, false)] {
        let s = Setup::new();
        s.w.clock.set_ms(at);
        let (writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["issued"])).await;
        let mut third = s.join("desktop").await;
        read_on(&mut third).await;
        // Observe the delete via a record read (holding a put-back not yet protecting the feed)
        // with no proved original write time yet.
        s.protocol.hold_deletes.store(true, SeqCst);
        let key = reader.record_key(&target).unwrap();
        let _ = reader.read_record(&target).await.unwrap();
        let id = reader.state.put_backs.keys().next().copied().unwrap();
        {
            let mut hold = reader.state.put_backs.get(&id).unwrap().clone();
            assert!(!hold.protects);
            hold.observation.written_at_ms = None;
            hold.observation.time_proved = false;
            hold.observation.proof = None;
            let mut tx = reader.tx().unwrap();
            tx.put(&hold.store_key(), &hold).unwrap();
            reader.commit(tx).await.unwrap();
            reader.state.put_backs.insert(id, hold);
        }
        // Superseding the delete turns its feed item into a bare FeedItem::Stub whose
        // verified envelope carries the original write time `at`.
        let _ = third.read_record_fresh(&target).await.unwrap();
        s.w.clock.set_ms(at + 15);
        third
            .put_record(&target, &value(&["other"]), vec![])
            .await
            .unwrap();
        // Close the writer's earlier certificate while keeping the writer listed.
        let old_cert = writer.cert().clone();
        let renewed_cert =
            issue_cert(&s.w.alice, &writer.state.keys, &AppSpec::default(), at + 10).unwrap();
        s.w.next_doc(|body| list_renewal(body, &old_cert, &renewed_cert, Some(until)));
        reader.refresh_identity().await.unwrap();
        *s.protocol.put_back_time.lock().unwrap() = None;
        let successor_before = s.protocol.successor_calls.load(SeqCst);
        s.w.clock.set_ms(at + 20);
        let report = reader.receive(None).await.unwrap();
        if counts {
            assert_eq!(*s.protocol.put_back_time.lock().unwrap(), Some(at));
            let hold = reader.state.put_backs.get(&id).unwrap();
            assert!(hold.observation.time_proved);
            assert_eq!(hold.observation.written_at_ms, Some(at));
            assert_eq!(hold.observation.key, key);
        } else {
            assert!(!reader.state.put_backs.contains_key(&id));
            assert_eq!(*s.protocol.put_back_time.lock().unwrap(), None);
            assert_eq!(s.protocol.successor_calls.load(SeqCst), successor_before);
            assert!(
                report
                    .events
                    .iter()
                    .any(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
            );
        }
    }
}

#[tokio::test]
async fn test_put_back_reread_dates_the_delete_before_its_callback() {
    use std::sync::atomic::Ordering::SeqCst;
    let (s, _, mut reader, _) = Box::pin(scoped_deletion_backup(true)).await;
    let mut hold = reader.state.put_backs.values().next().unwrap().clone();
    let proved = hold.observation.written_at_ms.unwrap();
    hold.observation.written_at_ms = Some(1);
    hold.observation.time_proved = false;
    s.protocol.hold_deletes.store(false, SeqCst);
    *s.protocol.put_back_time.lock().unwrap() = None;
    Box::pin(reader.try_put_back(hold)).await.unwrap();
    assert_eq!(*s.protocol.put_back_time.lock().unwrap(), Some(proved));
}

#[tokio::test]
async fn test_record_deletion_load_drops_distrusted_work_once() {
    for hold in [false, true] {
        let (s, writer, mut reader, mut backup) = Box::pin(scoped_deletion_backup(hold)).await;
        let mut tx = reader.tx().unwrap();
        if hold {
            let hold = &mut backup.put_backs[0];
            hold.observation.written_at_ms = None;
            tx.put(&hold.store_key(), hold).unwrap();
        } else {
            let observed = &mut backup.deletions[0];
            observed.written_at_ms = None;
            tx.put(&observed.store_key(), observed).unwrap();
        }
        reader.commit(tx).await.unwrap();
        remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        let id = reader.app_id();
        drop(reader);
        for _ in 0..2 {
            let mut loaded = App::load(s.env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
            assert!(loaded.state.deletions.is_empty() && loaded.state.put_backs.is_empty());
            assert_eq!(
                loaded
                    .take_events()
                    .iter()
                    .filter(|e| matches!(e, AppEvent::RestoreLeftBehind { owed_calls: 1, .. }))
                    .count(),
                1
            );
        }
    }
}

#[derive(Clone, Copy)]
enum UndatedDutySource {
    Load,
    Local,
    Backup,
}

async fn undated_stored_duties(source: UndatedDutySource) {
    for hold in [false, true] {
        let (s, mut writer, mut reader, target) = Box::pin(delete_scoped_record()).await;
        let earlier = reader.backup_layered().await.unwrap();
        let mut backup = Box::pin(observe_deletion(
            &s,
            &mut writer,
            &mut reader,
            &target,
            hold,
        ))
        .await;
        let observed = if hold {
            &mut backup.put_backs[0].observation
        } else {
            &mut backup.deletions[0]
        };
        observed.proof = None;
        observed.written_at_ms = None;
        observed.time_proved = false;
        observed.authenticated = false;
        let id = observed.id();
        let app = match source {
            UndatedDutySource::Load | UndatedDutySource::Local => {
                let mut tx = reader.tx().unwrap();
                if hold {
                    let h = &backup.put_backs[0];
                    tx.put(&h.store_key(), h).unwrap();
                } else {
                    tx.put(&observed.store_key(), observed).unwrap();
                }
                reader.commit(tx).await.unwrap();
                let app_id = reader.app_id();
                drop(reader);
                if matches!(source, UndatedDutySource::Load) {
                    App::load(s.env(), s.protocol.clone(), World::config(), app_id)
                        .await
                        .unwrap()
                } else {
                    Box::pin(App::restore(
                        s.env(),
                        s.protocol.clone(),
                        World::config(),
                        &earlier,
                    ))
                    .await
                    .unwrap()
                }
            }
            UndatedDutySource::Backup => {
                let store = Arc::new(MemoryStore::new());
                let env = || s.env_on(store.clone());
                let before = Box::pin(App::restore(
                    env(),
                    s.protocol.clone(),
                    World::config(),
                    &earlier,
                ))
                .await
                .unwrap();
                assert!(before.state.deletions.is_empty() && before.state.put_backs.is_empty());
                drop(before);
                Box::pin(App::restore(
                    env(),
                    s.protocol.clone(),
                    World::config(),
                    &backup,
                ))
                .await
                .unwrap()
            }
        };
        assert_eq!(app.state.put_backs.contains_key(&id), hold);
        assert_eq!(app.state.deletions.contains_key(&id), !hold);
    }
}

#[tokio::test]
async fn test_rule_load_undated() {
    Box::pin(undated_stored_duties(UndatedDutySource::Load)).await;
}

#[tokio::test]
async fn test_rule_restore_in_place_undated() {
    for source in [UndatedDutySource::Local, UndatedDutySource::Backup] {
        Box::pin(undated_stored_duties(source)).await;
    }
}

#[tokio::test]
async fn test_rule_put_back_hold_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    read_on(&mut reader).await;
    use std::sync::atomic::Ordering::SeqCst;
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    s.protocol.prepare_with_receipt.store(true, SeqCst);
    creator.delete_record(&target, vec![]).await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record_fresh(&target).await.unwrap();
    assert_eq!(reader.state.put_backs.len(), 1);
    assert!(
        reader
            .state
            .put_backs
            .values()
            .next()
            .unwrap()
            .observation
            .written_at_ms
            .is_none()
    );
    read_on(&mut reader).await;
    let hold = reader.state.put_backs.values().next().unwrap();
    assert!(hold.observation.written_at_ms.is_some());
}

#[tokio::test]
async fn test_rule_restore_fresh_undated() {
    for hold in [false, true] {
        let (s, _, _, backup) = Box::pin(scoped_deletion_backup(hold)).await;
        for (delete_proof, prior_proof) in [(true, true), (true, false), (false, true)] {
            let mut copy = backup.clone();
            let observed = if hold {
                &mut copy.put_backs[0].observation
            } else {
                &mut copy.deletions[0]
            };
            let proved_time = observed.written_at_ms.unwrap();
            assert!(observed.proof.is_some() && observed.written_at_ms.is_some());
            let prior = observed.predecessor.as_mut().unwrap();
            assert!(prior.source.proof.is_some() && prior.written_at_ms.is_some());
            if !delete_proof {
                observed.proof = prior.source.proof.clone();
                observed.written_at_ms = Some(1); // Before this writer was granted the role.
            }
            if !prior_proof {
                prior.source.proof = None;
            }
            let store = Arc::new(MemoryStore::new());
            let env = || s.env_on(store.clone());
            let restored = Box::pin(App::restore(
                env(),
                s.protocol.clone(),
                World::config(),
                &copy,
            ))
            .await
            .unwrap();
            let app_id = restored.app_id();
            drop(restored);
            let mut loaded = App::load(env(), s.protocol.clone(), World::config(), app_id)
                .await
                .unwrap();
            let tx = loaded.tx().unwrap();
            let retained = if hold {
                &loaded.state.put_backs.values().next().unwrap().observation
            } else {
                loaded.state.deletions.values().next().unwrap()
            };
            let expected = delete_proof.then_some(proved_time);
            let deletion = SignedOp::peek(&retained.operation).unwrap();
            loaded
                .with_deletion(retained, &deletion, &tx, |_, input, _| {
                    assert_eq!(input.base.written_at_ms, expected);
                    Ok(())
                })
                .unwrap();
            let prior = retained.predecessor.as_ref().unwrap();
            assert_eq!(prior.written_at_ms.is_some(), prior_proof);
        }
    }
}

#[tokio::test]
async fn test_record_deletion_restored_named_source_needs_its_own_version_proof() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("collection item");
    let source = value(&["issued"]);
    let key = writer
        .put_record(&target, &source, vec![])
        .await
        .unwrap()
        .key;
    read_on(&mut reader).await;
    let applied = s.w.dispatch.record(&key).unwrap().revision;
    let when = Condition::RecordCurrent {
        key,
        revision: applied,
        deleted: false,
    };
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    writer.delete_record(&target, vec![when]).await.unwrap();
    read_on(&mut reader).await;
    let mut backup = reader.backup_layered().await.unwrap();
    backup.deletions[0]
        .predecessor
        .as_mut()
        .unwrap()
        .source
        .proof = None;
    let mut restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    let receipt = &deletion_receipts(&restored).await[0];
    assert_eq!(receipt["value"].as_str().unwrap().as_bytes(), source);
    assert_eq!(receipt["dated"], false);
}

#[tokio::test]
async fn test_record_deletion_restore_an_older_signed_source_is_not_the_exact_predecessor() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("protected");
    writer
        .put_record(&target, &value(&["older"]), vec![])
        .await
        .unwrap();
    let older = writer.shared_evidence().await.unwrap().ops.pop().unwrap();
    writer
        .put_record(&target, &value(&["older", "current"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let mut backup = reader.backup().await.unwrap();
    backup.deletions[0].predecessor.as_mut().unwrap().source = older;
    let mut restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    restored.refresh_identity().await.unwrap();
    s.protocol.observation_unavailable.store(false, SeqCst);
    read_on(&mut restored).await;
    let receipts = deletion_receipts(&restored).await;
    assert_eq!(receipts.len(), 1);
    assert!(receipts[0]["value"].is_null());
}

#[tokio::test]
async fn test_record_deletion_an_earlier_view_preserves_the_restored_acknowledgement() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let target = s.target("issued item");
    let key = writer
        .put_record(&target, &value(&["issued"]), vec![])
        .await
        .unwrap()
        .key;
    read_on(&mut reader).await;
    let prior = s.w.dispatch.record(&key).unwrap();
    let before = prior.seq;
    s.protocol.observe_deletes.store(true, SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    let backup = reader.backup_layered().await.unwrap();
    let mut restored = Box::pin(App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    ))
    .await
    .unwrap();
    restored.refresh_identity().await.unwrap();
    let current = s.w.dispatch.record(&key).unwrap();
    show_older(&s, &restored, &target, prior, true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(before),
        forked: false,
    });
    restored.read_record(&target).await.unwrap();
    assert_eq!(restored.state.deletion_receipts.len(), 1);
    show_older(&s, &restored, &target, current, true);
    restored.read_record(&target).await.unwrap();
    assert_eq!(deletion_receipts(&restored).await, receipts);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum OwnTarget {
    New,
    Existing,
    Deleted,
}

async fn own_write_while_deletion_is_owed(which: OwnTarget) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let original = value(&["issued"]);
    let (mut writer, mut reader, deleted, hash, _) = unread_deletion(&s, &original).await;
    let target = if which == OwnTarget::Deleted {
        deleted
    } else {
        s.target("another record")
    };
    if which == OwnTarget::Existing {
        reader
            .put_record(&target, &value(&["older"]), vec![])
            .await
            .unwrap();
    }
    s.protocol.observation_unavailable.store(true, SeqCst);
    read_on(&mut reader).await;
    assert_eq!(reader.state.deletions.len(), 1);

    let new = value(&["issued", "older", "updated"]);
    let result = reader.put_record(&target, &new, vec![]).await;
    let service = writer.read_record(&target).await.unwrap().unwrap();
    assert_eq!(service.content.value(), Some(new.as_slice()));
    let reported = result.unwrap();
    assert_eq!(reported.version, service.version);
    assert_eq!(reported.content, service.content);
    assert!(deletion_receipts(&reader).await.is_empty());
    assert_eq!(reader.state.deletions.len(), 1);

    s.protocol.observation_unavailable.store(false, SeqCst);
    read_on(&mut reader).await;
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0]["hash"], json!(hash));
    assert_eq!(receipts[0]["value"].as_str().unwrap().as_bytes(), original);
    assert!(reader.state.deletions.is_empty());
    let current = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(current.content, service.content);
    if which == OwnTarget::Deleted {
        assert!(reader.state.deletion_receipts.is_empty());
    }
}

#[tokio::test]
async fn test_record_deletion_own_creation_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::New)).await;
}

#[tokio::test]
async fn test_record_deletion_own_update_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::Existing)).await;
}

#[tokio::test]
async fn test_record_deletion_own_successor_while_observation_is_owed() {
    Box::pin(own_write_while_deletion_is_owed(OwnTarget::Deleted)).await;
}

#[tokio::test]
async fn test_record_deletion_unavailable_owner_resumes_before_the_successor() {
    Box::pin(resume_deletion(DeletionInstall::Original)).await;
}
#[tokio::test]
async fn test_record_deletion_fresh_restore_of_an_unanswered_observation() {
    Box::pin(resume_deletion(DeletionInstall::Fresh)).await;
}
#[tokio::test]
async fn test_record_deletion_older_in_place_restore_of_an_unanswered_observation() {
    Box::pin(resume_deletion(DeletionInstall::OlderInPlace)).await;
}

#[tokio::test]
async fn test_records_refused_reread_follows_the_delete_in_the_view() {
    use crate::client::answers::{FeedItem, FeedQuery};
    use pubky_dispatch_core::chain::ChainEnvelope;
    use pubky_dispatch_core::ops::Position;

    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive(None).await.unwrap();
    let target = s.target("n1");
    let key = phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap()
        .key;
    wallet.receive(None).await.unwrap();
    let first = wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let page = phone
        .client
        .feed(FeedQuery {
            after: Some(Position {
                generation: first.version.generation,
                seq: first.version.version - 1,
            }),
            limit: Some(1),
            wait: None,
        })
        .await
        .unwrap();
    let [FeedItem::Chain(item)] = page.items.as_slice() else {
        panic!("expected the first write");
    };
    let envelope = ChainEnvelope::parse(&item.stub.envelope).unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    let deleted = s.w.dispatch.record(&key).unwrap();

    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive(None).await.unwrap();
    phone.refresh_identity().await.unwrap();
    // The read has the earlier certificate, but no proof to date its delete before
    // the reduction. The phone keeps its own value and follows the delete.
    s.w.dispatch.lock().shared.hide_proofs = true;
    let mut tx = phone.tx().unwrap();
    assert_eq!(
        phone
            .feed_record_write(item, &envelope, page.server_time_ms, &mut tx)
            .await
            .unwrap(),
        crate::app::records::WriteRead::Refused
    );
    phone.commit(tx).await.unwrap();
    let held = phone.held_record(&key).await.unwrap().unwrap();
    let base = held
        .delete_base()
        .expect("the followed write is the reread delete");
    assert_eq!(base.version, deleted.state.version);
    assert_eq!(base.item_hash, deleted.revision.item_hash);
}

#[tokio::test]
async fn test_records_delete_view_requires_the_signed_operation_hash() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("bob");
    wallet
        .put_record(&target, &value(&["one"]), vec![])
        .await
        .unwrap();
    let before = phone.read_record(&target).await.unwrap().unwrap();
    let key = wallet.delete_record(&target, vec![]).await.unwrap().key;
    let observed = phone
        .record_view(&key, &target.collection)
        .await
        .unwrap()
        .unwrap();
    assert!(observed.covers_uploads);
    let (mut view, at) = (observed.view, observed.at);
    let signed = SignedOp::peek(&view.op).unwrap().item_hash().unwrap();
    view.revision.item_hash[0] ^= 1;
    view.divergent = true;
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await;
    assert!(
        matches!(
            read,
            Err(AppError::Dispatch(
                crate::error::ClientError::InvalidResponse(_)
            ))
        ),
        "{read:?}"
    );
    assert!(tx.is_empty());
    assert!(!phone.is_divergent(&key).await.unwrap());
    assert_eq!(phone.shared_record(&key).await.unwrap(), Some(before));
    assert!(phone.flagged_writes().await.unwrap().is_empty());

    view.revision.item_hash = signed;
    let mut tx = phone.tx().unwrap();
    let read = phone
        .take_view(
            &view,
            at,
            Some(crate::app::records::ExpectedRecord::at(
                &key,
                &target.collection,
            )),
            true,
            &mut tx,
        )
        .await
        .unwrap();
    assert_eq!(read, crate::app::records::WriteRead::Taken);
    phone.commit(tx).await.unwrap();
    assert_eq!(
        phone
            .held_record(&key)
            .await
            .unwrap()
            .unwrap()
            .delete_base()
            .unwrap()
            .item_hash,
        signed
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UploadedDelete {
    Same,
    Other,
    OtherBeforeOriginalReceipt,
}

/// Read a delete, then recover the account with that operation or a different delete at its
/// version.
async fn recovery_after_delete_upload(uploaded: UploadedDelete) {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let mut reader = s.join("reader").await;
    let different = matches!(
        uploaded,
        UploadedDelete::Other | UploadedDelete::OtherBeforeOriginalReceipt
    );
    let without_receipt = uploaded == UploadedDelete::Other;
    // When the wallet and reader have only a proofless read, the original writer
    // stays offline through recovery.
    let mut offline_writer = if without_receipt {
        Some(s.join("writer").await)
    } else {
        None
    };
    let writer = offline_writer.as_mut().unwrap_or(&mut wallet);
    let target = s.target("bob");
    writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = writer.delete_record(&target, vec![]).await.unwrap().key;
    if without_receipt {
        s.w.dispatch.lock().shared.hide_proofs = true;
        wallet.read_record(&target).await.unwrap().unwrap();
    }
    let original_delete = s.w.dispatch.record(&key).unwrap();
    assert!(original_delete.state.deleted);
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
    assert_eq!(reader.state.deletion_receipts.len(), 1);
    assert_eq!(
        deletion_receipts(&reader).await[0]["original"],
        !without_receipt
    );
    assert_eq!(
        deletion_receipts(&reader).await[0]["hash"],
        json!(original_delete.revision.item_hash)
    );
    for app in [&wallet, &reader] {
        let evidence = app.shared_evidence().await.unwrap();
        let delete = evidence
            .ops
            .iter()
            .find(|write| write.op == original_delete.op)
            .expect("both apps hold the original signed delete");
        assert_eq!(delete.proof.is_some(), !without_receipt);
    }
    s.w.dispatch.lock().shared.hide_proofs = false;
    let original = SignedOp::peek(&original_delete.op).unwrap();
    let (op, cert) = if !different {
        (original, wallet.cert().signed().clone())
    } else {
        let mut body = original.body().clone();
        body.batch.id = [70; 16];
        body.app_id = Some(app_keys("phone").app_id_bytes());
        (
            SignedOp::sign(&app_keys("phone"), body).unwrap(),
            phone.cert().signed().clone(),
        )
    };
    let prev = s.w.dispatch.identity_doc().unwrap().hash();
    let doc =
        s.w.signer
            .sign_next(|body| {
                body.generation = 2;
                body.recovery_from = Some(1);
            })
            .unwrap();
    s.w.dispatch.recover_in_place(&doc, prev).unwrap();
    phone.receive_known(None).await.unwrap();
    let upload = json!({ "records": [{ "op": op.signed(), "cert": cert }] });
    let answer =
        s.w.dispatch
            .handle(&crate::transport::Request {
                method: "POST".into(),
                origin: ORIGIN.into(),
                path_and_query: format!("/v1/{}/recovery/upload", s.w.alice.id()),
                headers: vec![crate::transport::Header::new(
                    "dispatch-app",
                    &pubky_dispatch_core::enc::zbase32_encode(&app_keys("phone").app_id_bytes()),
                )],
                body: upload.to_string().into_bytes(),
                timeout: crate::transport::TimeoutClass::Bulk,
            })
            .unwrap();
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    let taken = s.w.dispatch.record(&key).unwrap();
    assert_eq!(taken.state.version, original_delete.state.version);
    assert_ne!(
        taken.revision.generation,
        original_delete.revision.generation
    );
    assert_eq!(
        taken.revision.item_hash == original_delete.revision.item_hash,
        !different
    );
    if uploaded == UploadedDelete::Same {
        phone.read_record(&target).await.unwrap();
        let receipts = deletion_receipts(&phone).await;
        assert_eq!(receipts.len(), 1);
        assert_eq!(
            receipts[0]["hash"],
            json!(original_delete.revision.item_hash)
        );
        assert_eq!(receipts[0]["original"], false);
    }
    reader.receive_known(None).await.unwrap();
    let recovered = s.w.dispatch.record(&key).unwrap();
    if uploaded == UploadedDelete::OtherBeforeOriginalReceipt {
        assert_eq!(recovered.op, original_delete.op);
        assert_eq!(recovered.state.version, original_delete.state.version);
    } else {
        assert_eq!(recovered.op, taken.op);
    }
    let held = reader.read_record(&target).await.unwrap().unwrap();
    assert_eq!(held.divergent, different);
    assert_eq!(
        held.different_write_at_held_version,
        uploaded == UploadedDelete::Other,
        "only a different signed delete at the held version changes the write base"
    );
    assert_eq!(
        reader.state.deletion_receipts.is_empty(),
        uploaded == UploadedDelete::Other
    );
    let receipts = deletion_receipts(&reader).await;
    assert_eq!(receipts.len(), 1);
    assert_eq!(
        receipts[0]["hash"],
        json!(original_delete.revision.item_hash)
    );
    if uploaded == UploadedDelete::Other {
        assert_eq!(
            s.w.dispatch.record(&key).unwrap().revision,
            taken.revision,
            "the delete stays current"
        );
        // The service reports that it has forgotten the delete. The next write creates
        // the record, and no longer builds on either signed delete.
        s.w.dispatch.lock().shared.records.remove(&key);
        let held = reader.read_record(&target).await.unwrap().unwrap();
        assert!(!held.different_write_at_held_version);
        assert_eq!(
            reader.record_condition(&key).await.unwrap(),
            Condition::RecordVersion {
                key,
                version: RecordVersion::NONE
            }
        );
    }
}

#[tokio::test]
async fn test_records_recovery_uploads_another_delete_at_the_held_version() {
    Box::pin(recovery_after_delete_upload(UploadedDelete::Other)).await;
}

#[tokio::test]
async fn test_records_recovery_restores_a_proved_delete_after_a_different_upload() {
    Box::pin(recovery_after_delete_upload(
        UploadedDelete::OtherBeforeOriginalReceipt,
    ))
    .await;
}

#[tokio::test]
async fn test_records_recovery_uploads_the_same_delete() {
    Box::pin(recovery_after_delete_upload(UploadedDelete::Same)).await;
}

#[tokio::test]
async fn test_scripted_records_current_condition_on_a_forgotten_delete_shows_zero() {
    // A `record_current` naming a delete the Dispatch forgot fails with version 0 current
    // (Dispatch wire 6.3): the app takes the key as absent, so its next condition holds.
    use pubky_dispatch_core::ops::Condition;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = created_and_deleted(&mut wallet, &target).await;
    read_on(&mut wallet).await;
    read_on(&mut phone).await;
    assert!(!held_at_dispatch(&s, &key), "forgotten");
    // The held delete named exactly, as over a write not read since a provider loss.
    let held = wallet.held_record(&key).await.unwrap().unwrap();
    let named = held.condition(&key, Some(u64::MAX));
    assert!(
        matches!(named, Condition::RecordCurrent { deleted: true, .. }),
        "{named:?}"
    );
    let fenced = |condition: Condition, pubky: u8| {
        OpBatch::new().op_if(OpKind::DenyPut { pubky: [pubky; 32] }, vec![condition])
    };
    let refused = wallet.submit_batch(fenced(named, 9)).await;
    let Err(AppError::Dispatch(crate::error::ClientError::Dispatch { current, .. })) = &refused
    else {
        panic!("{refused:?}")
    };
    assert_eq!(
        current["record_version"],
        json!({"key": pubky_dispatch_core::enc::b64(&key), "generation": 0, "version": 0})
    );
    let absent = wallet.record_condition(&key).await.unwrap();
    assert_eq!(
        absent,
        Condition::RecordVersion {
            key,
            version: RecordVersion::NONE
        }
    );
    wallet.submit_batch(fenced(absent, 10)).await.unwrap();
}

/// A listing stopped on the read's page budget has listed the family `sample.items` to its
/// end under the kiosk sub-scope and stopped inside `sample.big`. A renewal that adds the
/// till sub-scope is taken before the next read, from the Homeserver. The till record of
/// `sample.items` came as a stub in the feed, so only a listing brings it: the renewal owes
/// a listing from the beginning, the family included.
#[tokio::test]
async fn test_records_renewal_widening_a_listing_under_way_lists_from_the_beginning() {
    renewal_widening_a_listing(true).await;
}

/// The same with the listing made in one read: the widening owes a listing of its own.
#[tokio::test]
async fn test_records_renewal_widening_after_a_whole_listing_lists_again() {
    renewal_widening_a_listing(false).await;
}

async fn renewal_widening_a_listing(split: bool) {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    let big = Collection::with_sub_scopes("sample.big", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone(), big.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&till, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&till).unwrap();
    for n in 0..crate::app::LISTING_PAGES_PER_READ + 2 {
        let target = RecordTarget::new(big.sub_scope("kiosk").unwrap(), format!("b{n}").as_bytes());
        phone
            .put_record(&target, &value(&["b"]), vec![])
            .await
            .unwrap();
    }
    wallet.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive_known(None).await.unwrap();
    assert!(!wallet.listing_owed().await.unwrap());
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    // The renewal is stored at the Dispatch: the wallet sees it in its feed and keeps it.
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), earlier.hash());
    // A missed item owes a listing; with one record a page, the family's one page, then
    // the records of `sample.big`, more than the rest of the read's page budget.
    if split {
        s.w.dispatch.lock().max_page_bytes = 1;
    }
    s.w.dispatch.push_missed(1, START, START);
    let report = wallet.receive_known(None).await.unwrap();
    assert_eq!(report.more, split, "{:?}", report.events);
    assert_eq!(wallet.listing_owed().await.unwrap(), split);
    // The document listing the renewal, taken from the Homeserver before the next read.
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.refresh_identity().await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(wallet.listing_owed().await.unwrap());
    store_parts_for(&s, &renewed);
    for _ in 0..8 {
        let report = wallet.receive_known(None).await.unwrap();
        if !report.more && !wallet.listing_owed().await.unwrap() {
            break;
        }
    }
    assert!(!wallet.listing_owed().await.unwrap(), "the listing ended");
    assert!(
        wallet.shared_record(&key).await.unwrap().is_some(),
        "the till record of the family listed before the renewal is listed"
    );
}

/// A record change whose delivery failed goes to the Dispatch at the next read, before the
/// feed, also in a read whose owed listing waits for a scope key: senders reading the
/// directory see the new record without waiting for the key.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_still_delivers_a_kept_record() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let me = app.app_id();
    app.receive(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    s.w.clock.advance_ms(1_000);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap_err();
    let kept = app.record().clone();
    assert_ne!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
}

/// An owed publication goes at the next read, also one whose owed listing waits for a scope
/// key, for an app whose devices don't share its keys: nothing a feed shows bears on it.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_still_publishes_what_is_owed() {
    let s = Setup::new();
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let config = AppConfig {
        publishes_record: true,
        ..World::config()
    };
    let mut app = App::join(s.env(), s.protocol.clone(), config, request)
        .await
        .unwrap();
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    app.receive(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    let accepted = app.record().clone();
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&accepted));
    for _ in 0..2 {
        app.receive(None).await.unwrap();
        s.w.clock.advance_ms(crate::app::PUBLISHED_CHECK_MS);
    }
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path)
            == Some(serde_json::to_vec(&accepted).unwrap()),
        "the Dispatch holds the new record, the Homeserver still the old one"
    );
}

/// A read that delivers a kept record publishes it too, also when its owed listing then
/// waits for a scope key: the Dispatch accepted the record in that read, so the app is
/// current, and the Homeserver needn't keep the older record meanwhile.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_publishes_the_record_it_delivers() {
    let s = Setup::new();
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let config = AppConfig {
        publishes_record: true,
        ..World::config()
    };
    let mut app = App::join(s.env(), s.protocol.clone(), config, request)
        .await
        .unwrap();
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    app.receive(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    s.w.clock.advance_ms(1_000);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap_err();
    let kept = app.record().clone();
    app.receive(None).await.unwrap();
    assert_eq!(s.w.dispatch.app(&me).record.as_ref(), Some(&kept));
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path) == Some(serde_json::to_vec(&kept).unwrap()),
        "delivered in the read, not published"
    );
}

/// A read whose owed listing waits for a scope key reads no feed, so an app whose devices
/// share its keys writes no missing Homeserver copy back in it: another device may have
/// deleted the copy to leave, and only a feed would show the departure (Dispatch spec 4.2).
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_writes_no_missing_copy_back() {
    let s = Setup::new();
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let config = AppConfig {
        publishes_record: true,
        ..World::config()
    };
    let mut app = App::join(s.env(), s.protocol.clone(), config, request)
        .await
        .unwrap();
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    app.set_multi_device(true).await.unwrap();
    app.receive(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    s.w.homeserver.remove(s.w.alice.public(), &path);
    s.w.clock.advance_ms(crate::app::PUBLISHED_CHECK_MS);
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    assert!(s.w.homeserver.file(s.w.alice.public(), &path).is_none());
}

/// A publishing app whose owed listing waits for a scope key: joined, its scope keys
/// dropped, and a `missed` item read so that the listing is owed.
async fn publishing_app_waiting_for_a_key(s: &Setup) -> App {
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let config = AppConfig {
        publishes_record: true,
        ..World::config()
    };
    let mut app = App::join(s.env(), s.protocol.clone(), config, request)
        .await
        .unwrap();
    app.receive_known(None).await.unwrap();
    app.state.scope_keys.keys.clear();
    let mut tx = app.tx().unwrap();
    tx.delete_prefix("scope/").unwrap();
    app.commit(tx).await.unwrap();
    s.w.dispatch.push_missed(3, START, START + 1);
    app.receive_known(None).await.unwrap();
    assert!(app.listing_owed().await.unwrap());
    app
}

/// A single-device app revoked while offline, whose publication is owed and
/// whose copy the signer's clean-up deleted, writes nothing back in a read that waits for
/// a key: the key bundle read is refused first.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_revoked_app_writes_nothing_back() {
    let s = Setup::new();
    let mut app = publishing_app_waiting_for_a_key(&s).await;
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    assert!(app.state.pending_publish.is_some());
    s.w.dispatch.revoke(me).unwrap();
    s.w.homeserver.remove(s.w.alice.public(), &path);
    let outcome = app.receive(None).await;
    assert!(
        s.w.homeserver.file(s.w.alice.public(), &path).is_none(),
        "{outcome:?}"
    );
}

/// A read that delivers a kept record and then waits for a key, with the
/// Homeserver down, reports the failed publication once.
#[tokio::test]
async fn test_records_listing_waiting_for_a_key_reports_a_failed_publication_once() {
    let s = Setup::new();
    let mut app = publishing_app_waiting_for_a_key(&s).await;
    s.w.clock.advance_ms(1_000);
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/ops".into(),
        after: 0,
    });
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap_err();
    app.take_events();
    s.w.homeserver.set_down(true);
    let report = app.receive(None).await.unwrap();
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::ListingWaitsForKey)),
        "{:?}",
        report.events
    );
    let failed = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
        .count();
    assert_eq!(failed, 1, "{:?}", report.events);
}

/// An owed publication goes at a read whose owed listing goes on at the next read, as at one
/// whose listing waits for a key: that read reads no feed and hands nothing over, and makes
/// one publication attempt.
#[tokio::test]
async fn test_records_listing_that_goes_on_still_publishes_what_is_owed_once_a_read() {
    let s = Setup::new();
    let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
    let config = AppConfig {
        publishes_record: true,
        ..World::config()
    };
    let mut app = App::join(s.env(), s.protocol.clone(), config, request)
        .await
        .unwrap();
    let me = app.app_id();
    let path = pubky_dispatch_core::records::app_record_path(&me);
    // Three reads' page budgets and two records more, one a listing page: a listing takes
    // four reads.
    for n in 0..3 * crate::app::LISTING_PAGES_PER_READ + 2 {
        let target = RecordTarget::new(items(), format!("n{n}").as_bytes());
        app.put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
    }
    app.receive_known(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    app.receive_known(None).await.unwrap();
    s.w.dispatch.lock().max_page_bytes = 1;
    s.w.dispatch.push_missed(1, START, START);
    let shop = s.peer.apps()[0].cert.app_id();
    let (_, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            shop,
            "sample.note",
            json!({ "text": "behind it" }),
            &[me],
        )
        .unwrap();
    assert!(app.receive_known(None).await.unwrap().more);
    assert!(app.listing_owed().await.unwrap());
    // A record change the Dispatch accepts and the Homeserver doesn't take: owed.
    s.w.clock.advance_ms(1_000);
    s.w.homeserver.fail_writes(1, false);
    let member = serde_json::Map::from_iter([("a".to_owned(), json!(1))]);
    app.set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    assert!(app.state.pending_publish.is_some());
    app.take_events();
    let accepted = app.record().clone();
    // The Homeserver down: the read tries once, and reports it once.
    s.w.homeserver.set_down(true);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    let failed = report
        .events
        .iter()
        .filter(|e| matches!(e, AppEvent::RecordPublishFailed { .. }))
        .count();
    assert_eq!(failed, 1, "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 0);
    // Back up: the next read, its listing still going on, publishes.
    s.w.homeserver.set_down(false);
    let report = app.receive_known(None).await.unwrap();
    assert!(report.more, "{:?}", report.events);
    assert_eq!(
        s.w.homeserver.file(s.w.alice.public(), &path),
        Some(serde_json::to_vec(&accepted).unwrap())
    );
    assert_eq!(handed(&s, &note.msg_id), 0);
    // The listing ends, and the entry behind the item is handed over.
    let report = app.receive_known(None).await.unwrap();
    assert!(!report.more, "{:?}", report.events);
    assert_eq!(handed(&s, &note.msg_id), 1);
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

#[tokio::test]
async fn test_records_renewal_another_device_took_that_widens_lists_the_family() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&till, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]);
    store_parts_for(&s, &renewed);
    renewal_another_device_took(&s, &earlier, &renewed);
    for _ in 0..4 {
        wallet.receive(None).await.unwrap();
        if wallet.cert().hash() == renewed.hash() && !wallet.listing_owed().await.unwrap() {
            break;
        }
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(!wallet.listing_owed().await.unwrap());
    assert!(
        wallet.shared_record(&key).await.unwrap().is_some(),
        "the widened family is listed"
    );
}

#[tokio::test]
async fn test_records_renewal_another_device_took_that_narrows_owes_no_listing() {
    let s = Setup::new();
    let family =
        Collection::with_sub_scopes("sample.items", Policy::new("sample-a", &["sample-a"]));
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]).await;
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(!wallet.listing_owed().await.unwrap());
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    store_parts_for(&s, &renewed);
    renewal_another_device_took(&s, &earlier, &renewed);
    for _ in 0..3 {
        wallet.receive(None).await.unwrap();
        if wallet.cert().hash() == renewed.hash() {
            break;
        }
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(
        !wallet.listing_owed().await.unwrap(),
        "a narrowing owes none"
    );
    wallet.receive(None).await.unwrap();
}

/// The wallet saw a record, then deleted it itself. What it saw stays seen: the phone's
/// write that brings the record back without it is flagged, and one that holds it is taken
/// (Dispatch spec 8.2).
#[tokio::test]
async fn test_records_own_delete_keeps_what_was_seen() {
    for (back, taken) in [(&["b"][..], false), (&["a", "c"][..], true)] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("n1");
        phone
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        wallet.receive(None).await.unwrap();
        let key = wallet.record_key(&target).unwrap();
        let before = wallet.record_seen(&key).await.unwrap();
        assert!(before.is_some());
        wallet.delete_record(&target, vec![]).await.unwrap();
        assert_eq!(
            wallet.record_seen(&key).await.unwrap(),
            before,
            "the mark stays after the own delete"
        );
        phone.receive(None).await.unwrap();
        phone
            .put_record(&target, &value(back), vec![])
            .await
            .unwrap();
        let report = wallet.receive(None).await.unwrap();
        let flagged = report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. }));
        let held = wallet.shared_record(&key).await.unwrap().unwrap();
        if taken {
            assert!(!flagged, "{:?}", report.events);
            assert_eq!(ids(held.content.value()), back.to_vec());
        } else {
            assert!(
                flagged,
                "a write that drops what was seen: {:?}",
                report.events
            );
            assert_eq!(held.content, RecordContent::Deleted, "not taken");
        }
    }
}

/// Whether `events` hold a flagged write of `key` by `writer`.
fn flagged_by(events: &[AppEvent], key: &[u8; 32], writer: [u8; 16]) -> bool {
    events.iter().any(|e| {
        matches!(e, AppEvent::WriteFlagged { key: k, writer: w, .. } if k == key && *w == writer)
    })
}

/// The wallet saw `["a"]`, the phone's, and deleted the record itself.
async fn seen_then_deleted(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive_known(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    wallet.delete_record(&target, vec![]).await.unwrap();
    (wallet, phone, target, key)
}

fn lifetime_version(version: RecordVersion) -> Vec<u8> {
    serde_json::to_vec(&[version.generation, version.version]).unwrap()
}

/// Both the author and an app reading a verified deletion accept a new first value
/// after reloading. A live write that drops a seen item still fails its ordinary check.
#[tokio::test]
async fn test_record_lifetime_ends_for_the_deleting_app_and_its_reader() {
    let s = Setup::new();
    s.protocol
        .end_mark_at_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let wallet_id = wallet.app_id();
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    assert!(matches!(phone.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
    assert_eq!(phone.record_seen(&key).await.unwrap(), None);
    let ended = lifetime_version(phone.shared_record(&key).await.unwrap().unwrap().version);
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(ended.clone())
    );
    assert_eq!(
        phone.protocol_get("sample", &key).await.unwrap(),
        Some(ended.clone())
    );
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), wallet_id)
        .await
        .unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if ids(r.content.value()) == ["b"]));
    phone
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Kept {
            reason: KeptReason::Refused,
            ..
        }
    ));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["b"]
    );
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(ended)
    );
}

#[tokio::test]
async fn test_record_lifetime_keeps_its_mark_through_an_unreadable_value_and_reload() {
    let s = Setup::new();
    s.protocol
        .end_mark_at_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (wallet, _phone, target, key) = second_device_write_unopened(&s).await;
    let id = wallet.app_id();
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(matches!(
        wallet.shared_record(&key).await.unwrap().unwrap().content,
        RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
    ));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x"]
    );
    wallet.receive(None).await.unwrap();
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if ids(r.content.value()) == ["a", "x", "y"]));
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"]
    );
    assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
}

#[tokio::test]
async fn test_record_lifetime_waits_for_a_delete_view_covering_the_upload() {
    Box::pin(async {
        let s = Setup::new();
        s.protocol
            .end_mark_at_delete
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let target = s.target("shared");
        let key = wallet.record_key(&target).unwrap();
        phone
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        wallet.read_record_fresh(&target).await.unwrap();
        let mark = wallet.record_seen(&key).await.unwrap().unwrap();
        phone.delete_record(&target, vec![]).await.unwrap();
        let deletion = s.w.dispatch.seq();

        // The upload duty is recorded before its key GET is answered.
        let mut changes = pubky_dispatch_core::recovery::UploadChanges::default();
        changes.record(key);
        s.w.dispatch
            .chain_upload(phone.app_id(), changes.to_value())
            .unwrap();
        let upload = crate::app::FeedPosition {
            generation: wallet.own_identity().generation(),
            seq: s.w.dispatch.seq(),
        };
        let mut tx = wallet.tx().unwrap();
        wallet
            .mark_uploaded(upload, vec![key], vec![], &mut tx)
            .await
            .unwrap();
        wallet.commit(tx).await.unwrap();
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(deletion),
            forked: false,
        });
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept { .. }
        ));
        let id = wallet.app_id();
        drop(wallet);
        let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert_eq!(
            wallet.record_seen(&key).await.unwrap().as_deref(),
            Some(mark.as_slice())
        );
        // Reading the same held delete from that earlier position still keeps the mark.
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(deletion),
            forked: false,
        });
        assert!(matches!(
            wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Kept { .. }
        ));
        // The listing omits deleted keys. Its empty page cannot finish this lifetime.
        s.w.dispatch.fail_next(Fault::Head {
            path: "records?collection".into(),
            at: Some(deletion),
            forked: false,
        });
        let listed = wallet.list_collection(&target.collection).await.unwrap();
        assert_eq!(listed.records, 0);
        assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
        assert_eq!(wallet.record_seen(&key).await.unwrap(), Some(mark));
        assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
        let version = wallet.shared_record(&key).await.unwrap().unwrap().version;
        assert_eq!(
            wallet.protocol_get("sample", &key).await.unwrap(),
            Some(lifetime_version(version))
        );
        assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    })
    .await;
}

#[tokio::test]
async fn test_record_lifetime_commits_the_deleted_value_and_mark_together() {
    let s = Setup::new();
    s.protocol
        .end_mark_at_delete
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let store = Arc::new(FailingRecordCommit {
        inner: MemoryStore::new(),
        armed: std::sync::Mutex::new(None),
    });
    let env = || s.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
    let mut wallet = App::join(
        env(),
        s.protocol.clone(),
        World::config(),
        s.approve(&app_keys("wallet"), &ALL_PERMISSIONS),
    )
    .await
    .unwrap();
    let mut phone = s.join("phone").await;
    let target = s.target("shared");
    let key = wallet.record_key(&target).unwrap();
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.read_record_fresh(&target).await.unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    *store.armed.lock().unwrap() = Some(0);
    assert!(wallet.read_record_fresh(&target).await.is_err());
    let id = wallet.app_id();
    drop(wallet);
    let mut wallet = App::load(env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["a"]
    );
    assert_eq!(
        ids(wallet.record_seen(&key).await.unwrap().as_deref()),
        ["a"]
    );
    assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
    assert!(matches!(wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(r) if r.content == RecordContent::Deleted));
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    let version = wallet.shared_record(&key).await.unwrap().unwrap().version;
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(lifetime_version(version))
    );
}

/// An installation that has not read the original value can still observe its
/// verified deletion. A callback failure or oversized local write leaves it for retry.
#[tokio::test]
async fn test_record_lifetime_owner_can_retry_a_deletion_without_a_native_mark() {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    s.protocol.end_mark_at_delete.store(true, SeqCst);
    let mut phone = s.join("phone").await;
    let mut wallet = s.join("wallet").await;
    let target = s.target("shared");
    let key = wallet.record_key(&target).unwrap();
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    for setting in [
        &s.protocol.observation_unavailable,
        &s.protocol.large_receipt,
    ] {
        setting.store(true, SeqCst);
        assert!(wallet.read_record_fresh(&target).await.is_err());
        setting.store(false, SeqCst);
        assert_eq!(wallet.protocol_get("sample", &key).await.unwrap(), None);
    }
    let RecordRead::Fresh(deleted) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the read covers the deletion");
    };
    assert_eq!(deleted.content, RecordContent::Deleted);
    assert_eq!(
        wallet.protocol_get("sample", &key).await.unwrap(),
        Some(lifetime_version(deleted.version))
    );
}

/// The mark after an own delete is the one before it, not a mark of nothing.
#[tokio::test]
async fn test_records_own_delete_mark_is_the_one_before() {
    let s = Setup::new();
    let (wallet, _phone, _target, key) = seen_then_deleted(&s).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
}

/// The app's own write back after its own delete is never checked against the mark: it is
/// taken, and its mark is the one of what it wrote.
#[tokio::test]
async fn test_records_own_delete_then_own_write_back_marks_what_it_wrote() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let back = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(back.content.value()), ["b"]);
    assert!(!back.flagged);
    let events = wallet.unacknowledged_events().await.unwrap();
    assert!(!flagged_by(&events, &key, wallet.app_id()), "{events:?}");
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["b"]);
    // The phone took the wallet's delete and keeps what it saw: the wallet's write back,
    // which drops a, is flagged there.
    let report = phone.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, wallet.app_id()),
        "{:?}",
        report.events
    );
}

/// Two own deletes keep the mark from before the first.
#[tokio::test]
async fn test_records_own_delete_twice_keeps_the_mark() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let again = wallet.delete_record(&target, vec![]).await;
    assert!(again.is_ok(), "{again:?}");
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// Another app's delete the wallet took keeps the mark too, and the same write back is
/// flagged the same way.
#[tokio::test]
async fn test_records_another_apps_delete_keeps_the_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    phone.delete_record(&target, vec![]).await.unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
}

/// An own delete of a record the app never saw leaves no mark, and the phone's write after
/// it is taken.
#[tokio::test]
async fn test_records_own_delete_of_a_record_never_seen_keeps_no_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n9");
    let key = wallet.record_key(&target).unwrap();
    let _ = wallet.delete_record(&target, vec![]).await;
    assert_eq!(wallet.record_seen(&key).await.unwrap(), None);
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::WriteFlagged { .. })),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
}

/// A backup carries the mark of a record the app deleted (Dispatch spec 12.4 "Seen marks"):
/// an app restored between its own delete and the phone's write back without what it saw
/// flags the write, as the app it was restored from does.
#[tokio::test]
async fn test_records_own_delete_mark_is_carried_by_a_backup() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let backup = wallet.backup().await.unwrap();
    drop(wallet);
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(
        ids(restored.record_seen(&key).await.unwrap().as_deref()),
        ["a"]
    );
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let report = restored.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}

/// An own delete is never refused for a mark, and keeps the one held whatever the
/// protocol's marks weigh now.
#[tokio::test]
async fn test_records_own_delete_is_never_refused_for_its_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    *s.protocol.pad.lock().unwrap() = MAX_SEEN_MARK_BYTES;
    let deleted = wallet.delete_record(&target, vec![]).await;
    *s.protocol.pad.lock().unwrap() = 0;
    assert!(deleted.is_ok(), "{deleted:?}");
    assert!(!uncheckable(
        &wallet.unacknowledged_events().await.unwrap(),
        &key
    ));
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
}

/// The phone's write back is checked against the mark held, as built on what the wallet
/// holds; the wallet puts its delete back over the flagged write, keeping the mark, and the
/// phone's next write that still drops what was seen is flagged again.
#[tokio::test]
async fn test_records_own_delete_put_back_over_a_flagged_write_keeps_the_mark() {
    let s = Setup::new();
    let (mut wallet, mut phone, target, key) = seen_then_deleted(&s).await;
    let deleted = wallet.shared_record(&key).await.unwrap().unwrap().version;
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    s.protocol.bases.lock().unwrap().clear();
    let report = wallet.receive(None).await.unwrap();
    assert!(flagged_by(&report.events, &key, phone.app_id()));
    assert_eq!(
        *s.protocol.bases.lock().unwrap(),
        vec![WriteBase {
            repair: None,
            expected_version: deleted,
            held: true,
            conditions: Vec::new(),
            written_at_ms: Some(s.w.clock.now_ms()),
        }]
    );
    let put_back = wallet.delete_record(&target, vec![]).await.unwrap();
    assert_eq!(put_back.content, RecordContent::Deleted);
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&held)), ["a"]);
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["c"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}

/// The wallet's own write back after its own delete, its answer lost and its resend held
/// back by `429`, is read in the feed first, as any write there is.
#[tokio::test]
async fn test_records_own_write_back_read_in_the_feed_first_isnt_flagged() {
    let s = Setup::new();
    let (mut wallet, _phone, target, key) = seen_then_deleted(&s).await;
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    let me = wallet.app_id();
    let self_flagged = flagged_by(&report.events, &key, me);
    // Once the resend goes, its original proof settles the write either way.
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
    assert!(!self_flagged, "{:?}", report.events);
    assert!(
        wallet
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me),
        "no flagged write names the app itself"
    );
}

/// The same for an own write that drops what the app wrote before, no delete between: the
/// feed shows it before its answer, and it isn't flagged either.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_isnt_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    let me = wallet.app_id();
    assert!(!flagged_by(&report.events, &key, me), "{:?}", report.events);
    assert!(
        wallet
            .flagged_writes()
            .await
            .unwrap()
            .iter()
            .all(|flagged| flagged.writer != me),
        "no flagged write names the app itself"
    );
}

/// Make the wallet's write of `ids` at `target` reach its feed before its answer: the answer
/// is lost, the resend at the next read is held back by `429`, and that read reads the feed.
/// A second read once the `retry_after` passed settles it from its original proof.
async fn own_write_read_in_the_feed_first(
    s: &Setup,
    wallet: &mut App,
    target: &RecordTarget,
    ids: &[&str],
) {
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(target, &value(ids), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    wallet.receive_known(None).await.unwrap();
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive_known(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
}

/// An own write the feed showed before its answer marks what it wrote, as one taken from
/// its answer does: an app added later that builds on it, keeping what it holds, isn't
/// flagged at the wallet.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_marks_what_it_wrote() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    own_write_read_in_the_feed_first(&s, &mut wallet, &target, &["b"]).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    let mark = ids(Some(&held));
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    till.put_record(&target, &value(&["b", "c"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "mark {mark:?}: {:?}",
        report.events
    );
    assert_eq!(mark, ["b"]);
}

/// The same after an own delete: the write back the feed showed first marks what it wrote,
/// not what the wallet saw before the delete.
#[tokio::test]
async fn test_records_own_write_back_read_in_the_feed_first_marks_what_it_wrote() {
    let s = Setup::new();
    let (mut wallet, _phone, target, key) = seen_then_deleted(&s).await;
    own_write_read_in_the_feed_first(&s, &mut wallet, &target, &["b"]).await;
    let held = wallet.record_seen(&key).await.unwrap().unwrap();
    let mark = ids(Some(&held));
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    till.put_record(&target, &value(&["b", "c"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "mark {mark:?}: {:?}",
        report.events
    );
    assert_eq!(mark, ["b"]);
}

/// Two devices of one app share its keys (Dispatch spec 3.1 "Several devices"). Device B's
/// write that drops what device A saw is the app's own: A takes it, flags nothing, and marks
/// what B wrote.
#[tokio::test]
async fn test_records_second_device_write_is_the_apps_own() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    a.receive(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    assert_eq!(a.app_id(), b.app_id());
    b.put_record(&target, &value(&["a"]), vec![]).await.unwrap();
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    assert!(!held.flagged);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// A message following a record in one feed page checks the new mark and
/// signs its effect against the application that established it.
#[tokio::test]
async fn test_records_receive_checks_the_mark_of_the_preceding_write() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.qualify_items.store(true, Relaxed);
    s.protocol.observe_values.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive_known(None).await.unwrap();
    phone.receive_known(None).await.unwrap();
    phone
        .put_record(&target, &value(&["n1", "first"]), vec![])
        .await
        .unwrap();
    wallet.receive_known(None).await.unwrap();
    phone
        .put_record(&target, &value(&["n1", "first", "second"]), vec![])
        .await
        .unwrap();
    s.protocol.append_item_on_note.store(true, Relaxed);
    {
        let bob = s.peer.lock();
        let shop = &bob.apps[0];
        s.w.dispatch
            .send(
                bob.identity.key(),
                &shop.keys,
                &shop.cert,
                "sample.note",
                json!({ "text": "another item" }),
                &[wallet.app_id()],
            )
            .unwrap();
    }
    let report = wallet.receive_known(None).await.unwrap();
    let expected = value(&["n1", "first", "second", "third"]);
    let RecordRead::Fresh(current) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the message added its item");
    };
    assert_eq!(current.writer, wallet.app_id(), "{:?}", report.events);
    assert_eq!(current.content.value(), Some(expected.as_slice()));
    assert_eq!(
        wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref(),
        Some(expected.as_slice())
    );
    assert_eq!(wallet.record_seen(&key).await.unwrap(), Some(expected));
}

/// A second installation reports an incomplete list. Keep the qualified list and
/// the service's new revision until a write at that revision restores all its items.
#[tokio::test]
async fn test_records_qualified_mark_holds_an_incomplete_own_write_across_load() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.qualify_items.store(true, Relaxed);
    s.protocol.end_mark_at_delete.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let id = wallet.app_id();
    wallet.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    let original = value(&["n1", "first", "second"]);
    let short = value(&["n1", "first"]);
    wallet.put_record(&target, &original, vec![]).await.unwrap();
    let applied = s.w.dispatch.applied().len();
    assert!(matches!(
        wallet.put_record(&s.target("n2"), &original, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert!(matches!(
        wallet.put_record(&target, &short, vec![]).await,
        Err(AppError::Refused(Refusal::Usage(_)))
    ));
    assert_eq!(s.w.dispatch.applied().len(), applied);
    let mut other = App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        Arc::new(ItemsProtocol::default()),
        World::config(),
        &wallet.backup().await.unwrap(),
    )
    .await
    .unwrap();
    other.receive(None).await.unwrap();
    other.end_reconcile_all().await.unwrap();
    assert_eq!(other.app_id(), id);
    other.put_record(&target, &short, vec![]).await.unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(!flagged_by(&report.events, &key, id));
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert!(held.not_taken);
    assert_eq!(held.content.value(), Some(original.as_slice()));
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().not_taken);
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(original.as_slice())
    );
    wallet.read_record_fresh(&target).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().unwrap().not_taken);
    let complete = value(&["n1", "first", "second", "third"]);
    wallet.put_record(&target, &complete, vec![]).await.unwrap();
    let RecordRead::Fresh(held) = wallet.read_record_fresh(&target).await.unwrap() else {
        panic!("the completed list is current");
    };
    assert!(!held.not_taken && !held.flagged);
    assert_eq!(held.content.value(), Some(complete.as_slice()));
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(complete.as_slice())
    );
    wallet.delete_record(&target, vec![]).await.unwrap();
    assert!(wallet.record_seen(&key).await.unwrap().is_none());
    wallet.put_record(&target, &short, vec![]).await.unwrap();
    assert_eq!(
        wallet.record_seen(&key).await.unwrap().as_deref(),
        Some(short.as_slice())
    );
}

/// Device A of the wallet has seen `["a", "x"]`, the phone's; device B, restored from A's
/// backup on a store of its own, shares the app's keys.
async fn second_device(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    a.receive_known(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let store_b = Arc::new(MemoryStore::new());
    let mut b = App::restore(
        s.env_on(Arc::clone(&store_b) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive_known(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    (a, b, target, key)
}

/// Device B's write that drops what A saw, read by A in the record's view before its feed:
/// taken as the app's own and marked from what B wrote.
#[tokio::test]
async fn test_records_second_device_write_read_in_a_view_is_the_apps_own() {
    let s = Setup::new();
    let (mut a, mut b, target, key) = second_device(&s).await;
    b.put_record(&target, &value(&["a"]), vec![]).await.unwrap();
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert_eq!(ids(read.content.value()), ["a"]);
    assert!(!read.flagged);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    assert!(a.flagged_writes().await.unwrap().is_empty());
}

/// The same read in a listing a `missed` item owes, ahead of the write's chain item.
#[tokio::test]
async fn test_records_second_device_write_read_in_a_listing_is_the_apps_own() {
    let s = Setup::new();
    let (mut a, mut b, target, key) = second_device(&s).await;
    let now = s.w.clock.now_ms();
    s.w.dispatch.push_missed(1, now, now);
    b.put_record(&target, &value(&["a"]), vec![]).await.unwrap();
    let report = a.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, a.app_id()),
        "{:?}",
        report.events
    );
    assert!(a.flagged_writes().await.unwrap().is_empty());
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a"]);
    let mark = a.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// An own delete the feed shows before its answer keeps the mark held, as at its answer.
#[tokio::test]
async fn test_records_own_delete_read_in_the_feed_first_keeps_the_mark() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.delete_record(&target, vec![]).await.is_err());
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(held.content, RecordContent::Deleted);
    let mark = wallet.record_seen(&key).await.unwrap().unwrap();
    assert_eq!(ids(Some(&mark)), ["a"]);
}

/// Seal the next data epoch's keys for `apps`, after the signer moved the identity to it.
fn rotate_data_epoch(s: &Setup, apps: &[&App]) {
    let has_keys = |scope: &str| SampleProtocol::default().has_keys(scope);
    s.w.next_doc(|body| body.data_epoch = 2);
    for app in apps {
        for part in seal_bundle_parts(&s.w.alice, app.cert(), 1, 2, &has_keys).unwrap() {
            s.w.dispatch
                .signer_op(OpKind::KeyBundlePut(KeyBundlePut {
                    target_app_id: app.app_id(),
                    bundle: part.bundle,
                    first_epoch: part.first_epoch,
                    last_epoch: part.last_epoch,
                }))
                .unwrap();
        }
    }
}

/// Device B writes at a data epoch whose key device A doesn't hold yet, and A reads it in
/// the record's view, unopened. A keeps what it saw: the phone's later write that drops it
/// is flagged once A opens it.
#[tokio::test]
async fn test_records_second_device_write_waiting_for_its_key_keeps_the_mark() {
    let s = Setup::new();
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    a.receive(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    rotate_data_epoch(&s, &[&a, &phone]);
    // B keeps everything, at the new epoch.
    b.put_record(&target, &value(&["a", "x", "y"]), vec![])
        .await
        .unwrap();
    assert_eq!(b.data_epoch(), 2);
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert!(
        matches!(
            read.content,
            RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
        ),
        "{:?}",
        read.content
    );
    let after_b = ids(a.record_seen(&key).await.unwrap().as_deref());
    // The phone drops x and y, and A reads that unopened too before its feed.
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    a.read_record(&target).await.unwrap();
    let report = a.receive(None).await.unwrap();
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "mark after B's unopened write {after_b:?}, held {:?}: {:?}",
        held.content,
        report.events
    );
    assert_eq!(after_b, ["a", "x"]);
}

/// A record first taken from the feed and an own replacement share the observations
/// kept for this protocol, including when its selected backup restores on a new store.
#[tokio::test]
async fn test_records_protocol_observations_follow_the_record_and_its_selected_backup() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    s.protocol.observe_values.store(true, Relaxed);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    phone.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    // A superseded record is served as a stub (Dispatch wire 7.5). Read the first
    // value before its replacement, then read two still-live writes in one page.
    wallet.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["first", "second"]), vec![])
        .await
        .unwrap();
    phone
        .put_record(&s.target("n2"), &value(&["other"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(
        ids(wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first", "second", "other"]
    );
    wallet
        .put_record(&target, &value(&["third"]), vec![])
        .await
        .unwrap();
    assert!(matches!(
        wallet.read_record_fresh(&target).await.unwrap(),
        RecordRead::Fresh(_)
    ));
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["third"]
    );
    let before: Vec<Vec<String>> = serde_json::from_slice(
        &wallet
            .protocol_get("sample", b"previous-items")
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        before,
        [
            Vec::<String>::new(),
            vec!["first".to_owned()],
            Vec::<String>::new(),
            vec!["first".to_owned(), "second".to_owned()]
        ]
    );
    let backup = wallet.backup_layered().await.unwrap();
    let restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(
        ids(restored
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first", "second", "other", "third"]
    );
}

/// A local effect that doesn't fit cannot advance the record or its feed position.
/// The same signed application is taken after the owner can store its restriction.
#[tokio::test]
async fn test_records_protocol_observation_waits_for_its_local_writes() {
    use std::sync::atomic::Ordering::Relaxed;
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let key = wallet.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    s.protocol.observe_values.store(true, Relaxed);
    s.protocol
        .observation_bytes
        .store(crate::app::MAX_STEP_LOCAL_BYTES, Relaxed);
    let error = wallet.receive(None).await.unwrap_err();
    assert!(
        matches!(
            error,
            AppError::Store(crate::error::StoreError::TooLarge { .. })
        ),
        "{error:?}"
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert!(
        wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .is_none()
    );
    let me = wallet.app_id();
    drop(wallet);
    s.protocol.observation_bytes.store(0, Relaxed);
    let mut wallet = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["first"]
    );
    assert_eq!(
        ids(wallet
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["first"]
    );
}

/// The wallet changes `["a"]` to `["b"]`, loses the answer, and its feed shows the write
/// first: its mark is `["b"]` from then on, through the answer of the resend. Another app's
/// `["b", "c"]` on top of it is taken, not flagged.
#[tokio::test]
async fn test_records_own_write_read_in_the_feed_first_marks_b_before_and_after_its_answer() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    let me = wallet.app_id();
    s.w.dispatch
        .fail_next(Fault::LoseAnswer { path: "ops".into() });
    let error = wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap_err();
    assert!(error.kept_batch().is_some(), "{error:?}");
    // The resend is held back, so the feed shows the write first.
    s.w.dispatch.fail_next(Fault::Error {
        path: "ops".into(),
        code: ErrorCode::RateLimited,
        current: json!(null),
    });
    let report = wallet.receive(None).await.unwrap();
    assert!(!flagged_by(&report.events, &key, me), "{:?}", report.events);
    assert_eq!(
        wallet.kept_batches().await.unwrap().len(),
        1,
        "the answer is still owed"
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b"]);
    let after_feed = ids(wallet.record_seen(&key).await.unwrap().as_deref());
    assert_eq!(after_feed, ["b"], "the mark after the feed");
    // The resend's answer: the same write, which changes nothing.
    s.w.clock
        .advance_ms(crate::testing::SCRIPTED_RETRY_AFTER_S * 1000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    let after_answer = ids(wallet.record_seen(&key).await.unwrap().as_deref());
    assert_eq!(after_answer, ["b"], "the mark after the answer");
    // Another app, which took ["b"], writes ["b", "c"] on top of it.
    let mut till = s.join("till").await;
    till.receive(None).await.unwrap();
    till.put_record(&target, &value(&["b", "c"]), vec![])
        .await
        .unwrap();
    let report = wallet.receive(None).await.unwrap();
    assert!(
        !flagged_by(&report.events, &key, till.app_id()),
        "{:?}",
        report.events
    );
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["b", "c"]);
    assert!(!held.flagged);
    assert!(wallet.flagged_writes().await.unwrap().is_empty());
}

/// Device A of the wallet holds device B's `["a", "x", "y"]` unopened, sealed at data epoch
/// 2, its mark still `["a", "x"]`; the phone holds B's write. Returns A, the phone, the
/// target and the key.
async fn second_device_write_unopened(s: &Setup) -> (App, App, RecordTarget, [u8; 32]) {
    let mut a = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    a.set_multi_device(true).await.unwrap();
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    a.receive_known(None).await.unwrap();
    let key = a.record_key(&target).unwrap();
    let backup = a.backup().await.unwrap();
    let mut b = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    b.receive_known(None).await.unwrap();
    b.end_reconcile_all().await.unwrap();
    a.take_device_keys(b.device_keys()).await.unwrap();
    rotate_data_epoch(s, &[&a, &phone]);
    b.put_record(&target, &value(&["a", "x", "y"]), vec![])
        .await
        .unwrap();
    assert_eq!(b.data_epoch(), 2);
    let read = a.read_record(&target).await.unwrap().unwrap();
    assert!(
        matches!(
            read.content,
            RecordContent::Unreadable(Unopened::KeyNotHeld { .. })
        ),
        "{:?}",
        read.content
    );
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x"]
    );
    phone.receive_known(None).await.unwrap();
    let at_phone = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(at_phone.content.value()), ["a", "x", "y"]);
    (a, phone, target, key)
}

/// Once A reads on and takes the epoch's key, B's write opens: A's mark is what B wrote,
/// and the phone's later write that drops y is flagged.
#[tokio::test]
async fn test_records_second_device_write_reopened_with_its_key_marks_its_value() {
    let s = Setup::new();
    s.protocol
        .observe_values
        .store(true, std::sync::atomic::Ordering::Relaxed);
    let (mut a, mut phone, target, key) = second_device_write_unopened(&s).await;
    assert_eq!(
        ids(a
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["a", "x"],
    );
    a.receive(None).await.unwrap();
    assert_eq!(
        ids(a
            .protocol_get("sample", b"accepted-items")
            .await
            .unwrap()
            .as_deref()),
        ["a", "x", "y"],
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"]);
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"],
        "the mark once the record reopens"
    );
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    let report = a.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"], "not taken");
}

/// The same when A takes the key in a write of its own elsewhere (`409 stale_epoch`): the
/// key fetch reopens the record there (`reopen_unreadable`), with no read of its feed.
#[tokio::test]
async fn test_records_second_device_write_reopened_by_a_key_fetch_marks_its_value() {
    let s = Setup::new();
    let (mut a, mut phone, target, key) = second_device_write_unopened(&s).await;
    a.put_record(&s.target("n2"), &value(&["z"]), vec![])
        .await
        .unwrap();
    assert_eq!(a.data_epoch(), 2, "the key taken by the write");
    let held = a.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), ["a", "x", "y"], "reopened");
    assert_eq!(
        ids(a.record_seen(&key).await.unwrap().as_deref()),
        ["a", "x", "y"],
        "the mark once the record reopens"
    );
    phone
        .put_record(&target, &value(&["a", "x"]), vec![])
        .await
        .unwrap();
    let report = a.receive(None).await.unwrap();
    assert!(
        flagged_by(&report.events, &key, phone.app_id()),
        "{:?}",
        report.events
    );
}

/// Two slow Dispatches that keep failing, met first among those owed an app's removal: the
/// healthy Dispatch behind them gets it within one loop "flush while more" of the host.
#[tokio::test]
async fn test_send_two_slow_failing_peers_dont_starve_the_others() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.send(s.note("hello")).await.unwrap();
    let bob = pubky_dispatch_core::enc::pubky_id(&s.w.bob.public());
    let slow: Vec<_> = (0..300)
        .map(|n| identity(&format!("peer{n}")))
        .filter(|key| pubky_dispatch_core::enc::pubky_id(&key.public()) < bob)
        .take(2)
        .collect();
    assert_eq!(slow.len(), 2);
    let ns = crate::store::client_namespace(&app.app_id());
    for (n, key) in slow.into_iter().enumerate() {
        let origin = format!("https://slow{n}.example");
        let pubky = key.public();
        let published = PeerDispatch::new(
            key,
            &origin,
            Arc::clone(&s.w.clock),
            Arc::clone(&s.w.homeserver),
        );
        published
            .add_app(
                "shop",
                &AppSpec::new(&["sample-a"]),
                &["sample.note"],
                false,
            )
            .unwrap();
        s.router.add(
            &origin,
            Arc::new(SlowDown {
                clock: Arc::clone(&s.w.clock),
                ms: 25_000,
            }) as Arc<dyn Transport>,
        );
        let mut tx = crate::app::state::Tx::new(&ns);
        crate::app::directory::put_peer(
            &mut tx,
            &pubky,
            &crate::app::directory::PeerDispatch {
                known_version: Some(1),
                last_sent_ms: Some(s.w.clock.now_ms()),
            },
        )
        .unwrap();
        tx.commit(&StoreHandle::inline(
            Arc::clone(&s.w.store) as Arc<dyn StateStore>
        ))
        .await
        .unwrap();
    }
    let doc = s.w.next_doc(|body| {
        body.removed.push(RemovedApp {
            app_id: [9; 16],
            distrust_from: START,
        })
    });
    app.refresh_identity().await.unwrap();
    app.flush_outbox().await.unwrap();
    let held = s.peer.lock().peers.get(&s.w.alice.public()).cloned();
    assert!(
        held.is_some_and(|held| held.version() == doc.version()),
        "the healthy Dispatch has the removal"
    );
}

/// The wallet and a second device of it, restored from its backup into a store of its own;
/// then the signer removes the wallet, distrusted from an hour later, and publishes that
/// before the Dispatch takes it, as after a lost device. Returns the wallet, the second
/// device, which has read the removal, and `distrust_from`.
async fn removed_app_and_its_second_device(s: &Setup) -> (App, App, u64) {
    let mut wallet = s.join("wallet").await;
    let backup = wallet.backup().await.unwrap();
    let store = Arc::new(MemoryStore::new());
    let mut device = App::restore(
        s.env_on(Arc::clone(&store) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    s.w.clock.advance_ms(HOUR);
    let distrust_from = s.w.clock.now_ms();
    let me = wallet.app_id();
    s.w.signer
        .sign_next(|body| {
            body.apps.retain(|app| app.app_id != me);
            body.removed.push(RemovedApp {
                app_id: me,
                distrust_from,
            })
        })
        .unwrap();
    device.refresh_identity().await.unwrap();
    s.w.clock.advance_ms(HOUR);
    (wallet, device, distrust_from)
}

/// A write signed with the app's key, dated after the app's own `distrust_from`: the lost
/// device's, for all the identity can tell (Dispatch spec 3.1, 12.2 step 3). The app's other
/// device, which read its removal, doesn't take it as a trusted write of its own.
#[tokio::test]
async fn test_records_own_key_write_after_its_removal_cutoff_isnt_trusted() {
    let s = Setup::new();
    let (mut wallet, mut device, _) = removed_app_and_its_second_device(&s).await;
    let late = s.target("late");
    wallet
        .put_record(&late, &value(&["l"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&late).unwrap();
    device.read_record(&late).await.unwrap();
    let held = device.shared_record(&key).await.unwrap();
    assert!(held.as_ref().is_none_or(|held| held.doubtful), "{held:?}");
}

/// The same write with nothing dating it: a removed app's write without a time is doubtful
/// (Dispatch wire 6.2 "Accepting a write" step 4), at the app's other device too.
#[tokio::test]
async fn test_records_own_key_undated_write_after_its_removal_is_doubtful() {
    let s = Setup::new();
    let (mut wallet, mut device, _) = removed_app_and_its_second_device(&s).await;
    let late = s.target("late");
    wallet
        .put_record(&late, &value(&["l"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&late).unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    device.read_record(&late).await.unwrap();
    let held = device.shared_record(&key).await.unwrap();
    assert!(held.as_ref().is_none_or(|held| held.doubtful), "{held:?}");
}

#[tokio::test]
async fn test_rule_signer_removal_undated() {
    let (s, mut creator, mut reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator
        .put_record(&target, &value(&["original", "second"]), vec![])
        .await
        .unwrap()
        .key;
    remove_app(&s, creator.app_id());
    reader.refresh_identity().await.unwrap();
    s.w.dispatch.lock().shared.hide_proofs = true;
    reader.read_record(&target).await.unwrap();
    let held = reader.shared_record(&key).await.unwrap().unwrap();
    assert!(held.doubtful);
    assert_eq!(ids(held.content.value()), ["original", "second"]);
}

/// Another app's write that drops what the reader saw, shown first with a version the
/// service made implausible: ignored, nothing taken. Shown as it is, and from the feed with
/// a write on top of it, the mark of what the reader saw still catches both.
#[tokio::test]
async fn test_records_regression_shown_at_an_implausible_version_is_caught_later() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    wallet.receive(None).await.unwrap();
    phone
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let honest = s.w.dispatch.record(&key).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.state.version = RecordVersion::new(99, held.state.version.version);
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
    s.w.dispatch.lock().shared.records.insert(key, honest);
    wallet.read_record(&target).await.unwrap();
    let rules = flagged_rules(&wallet.take_events());
    assert!(
        rules.iter().any(|rule| rule.contains("dropped")),
        "{rules:?}"
    );
    phone
        .put_record(&target, &value(&["b", "c"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let held = wallet.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    let flagged = wallet.flagged_writes().await.unwrap();
    assert!(
        flagged
            .iter()
            .filter(|f| f.writer == phone.app_id() && f.reason.contains("dropped"))
            .count()
            >= 2,
        "{flagged:?}"
    );
}

/// The wallet's honest write under its renewed certificate, after the earlier one's renewal
/// closed, served with that earlier certificate, which verifies the signature too since
/// the key is the same: the service picked the certificate, so nothing names the wallet.
#[tokio::test]
async fn test_records_write_served_with_an_earlier_cert_names_no_app() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, _, _, earlier) = own_write_under_a_closed_renewal(&s).await;
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(earlier.signed().clone());
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The wallet's honest write under its renewed certificate, served with the earlier one,
/// read by a phone that holds only the earlier one, and `phone` after it: the phone reads
/// the directory for the renewed certificate, which counts, and takes the write. With
/// `fail_first`, that directory read fails to connect first.
async fn earlier_cert_view_read_with_the_directory(fail_first: bool) -> (Setup, App, [u8; 32]) {
    let (s, mut phone, target, key) = earlier_cert_view().await;
    if fail_first {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
        phone.read_record(&target).await.unwrap();
        assert!(phone.shared_record(&key).await.unwrap().is_none());
        s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
    }
    phone.read_record(&target).await.unwrap();
    (s, phone, key)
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
    wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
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

/// A healthy directory: the phone takes the wallet's write at its first read.
#[tokio::test]
async fn test_records_view_cert_settled_by_the_directory_is_taken() {
    let (_s, phone, key) = earlier_cert_view_read_with_the_directory(false).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The directory read fails to connect at the first read: nothing marks the certificate
/// asked, and a later read, past the pacing, reads the directory again and takes the write.
#[tokio::test]
async fn test_records_failed_directory_read_is_tried_again_later() {
    let (_s, phone, key) = earlier_cert_view_read_with_the_directory(true).await;
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["b"]);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// The wallet's honest write under its earlier certificate, made before the renewal
/// closed, served without the proof that dates it: the service withheld the proof, so
/// nothing names the wallet.
#[tokio::test]
async fn test_records_write_under_a_closed_renewal_served_without_its_proof_names_no_app() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (_wallet, target, key, _) = own_write_under_a_closed_renewal(&s).await;
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .proof = None;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let events = phone.take_events();
    assert!(flagged_rules(&events).is_empty(), "{events:?}");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
}

/// Another app's write with no standing, shown without its proof at a new version at each
/// read: the same write is one flagged write, at the version it was last shown at, however
/// often and at whatever version the service shows it.
#[tokio::test]
async fn test_records_one_write_shown_at_new_versions_is_flagged_once() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (wallet, target, key, earlier) = write_under_a_renewal_closed_to(&s, &["sample-c"]).await;
    let purged =
        s.w.signer
            .sign_next(|body| body.renewed.retain(|entry| entry.cert != earlier.hash()))
            .unwrap();
    s.w.dispatch.deliver_identity(&purged).unwrap();
    phone.refresh_identity().await.unwrap();
    let mut last = None;
    for bump in 0..4 {
        {
            let mut dispatch = s.w.dispatch.lock();
            let held = dispatch.shared.records.get_mut(&key).unwrap();
            held.proof = None;
            held.state.version = RecordVersion::new(
                held.state.version.generation,
                held.state.version.version + bump,
            );
            last = Some(held.state.version);
        }
        phone.read_record(&target).await.unwrap();
    }
    let flagged = phone.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1, "{flagged:?}");
    assert_eq!(flagged[0].writer, wallet.app_id());
    assert_eq!(Some(flagged[0].version), last);
}

/// Ten writes of the phone, each dropping what the wallet saw, each read from the feed: each
/// is flagged, and the record keeps the eight shown at the highest versions.
#[tokio::test]
async fn test_records_flagged_writes_are_bounded_per_record() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet.receive(None).await.unwrap();
    let mut versions = Vec::new();
    let mut flags = 0;
    for n in 0..10 {
        let item = format!("b{n}");
        phone
            .put_record(&target, &value(&[item.as_str()]), vec![])
            .await
            .unwrap();
        let key = phone.record_key(&target).unwrap();
        versions.push(s.w.dispatch.record(&key).unwrap().state.version);
        flags += flagged_rules(&wallet.receive(None).await.unwrap().events).len();
    }
    assert_eq!(flags, 10);
    let flagged = wallet.flagged_writes().await.unwrap();
    let mut kept: Vec<RecordVersion> = flagged.iter().map(|f| f.version).collect();
    kept.sort();
    assert_eq!(kept, versions[2..].to_vec());
    assert!(flagged.iter().all(|f| f.writer == phone.app_id()));
}

/// The wallet's write under its earlier certificate, before a reduction dropped the
/// record's write scope and closed, without a proof, as a recovery upload leaves it: the
/// phone doesn't take it and names no app, but follows its version, so it writes the record
/// over it.
#[tokio::test]
async fn test_records_upload_under_a_reduced_renewal_is_written_over() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    phone.receive(None).await.unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewal_of(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    let opened =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, None))
            .unwrap();
    let closed =
        s.w.signer
            .sign_next(|body| list_renewal(body, &earlier, &renewed, Some(until)))
            .unwrap();
    s.w.dispatch
        .signer_op(OpKind::CertPut {
            target_app_id: wallet.app_id(),
            cert: renewed.signed().clone(),
        })
        .unwrap();
    s.w.dispatch.deliver_identity(&opened).unwrap();
    s.w.dispatch.deliver_identity(&closed).unwrap();
    s.w.clock.advance_ms(2 * CLOCK_TOLERANCE_MS);
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.proof = None;
        held.uploaded = Some(false);
    }
    phone.refresh_identity().await.unwrap();
    phone.refresh_own_apps().await.unwrap();
    // Read, the write isn't taken, names no app, and the record doesn't read as flagged.
    phone.read_record(&target).await.unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(held.content.value()), vec!["a"]);
    assert!(!held.flagged);
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let written = phone
        .update_record(&target, vec![], |_| Some(value(&["a", "c"])))
        .await;
    assert!(written.is_ok(), "{written:?}");
}

/// A view of the key read whose write, signed by the phone, names another collection: the
/// phone signed that collection, so the write is flagged naming the phone.
#[tokio::test]
async fn test_records_write_of_another_collection_at_the_key_read_is_flagged() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    phone
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&target).unwrap();
    let genuine = s.w.dispatch.lock().shared.records[&key].op.clone();
    let mut body = SignedOp::peek(&genuine).unwrap().body().clone();
    if let OpKind::RecordPut(put) = &mut body.kind {
        put.collection = [7; 32];
    }
    let resigned = SignedOp::sign(&app_keys("phone"), body).unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.op = resigned.signed().clone();
        held.revision.item_hash = resigned.item_hash().unwrap();
        held.proof = None;
    }
    wallet.read_record(&target).await.unwrap();
    let events = wallet.take_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            AppEvent::WriteFlagged { writer, .. } if *writer == phone.app_id()
        )),
        "{events:?}"
    );
}

/// A directory that keeps failing, read for a writer's listed certificate: three reads of
/// the record within a minute send one directory request, and the write isn't taken.
#[tokio::test]
async fn test_records_failing_directory_is_asked_once_a_minute() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, _, _, earlier) = own_write_under_a_closed_renewal(&s).await;
    let target = s.target("n2");
    wallet
        .put_record(&target, &value(&["b"]), vec![])
        .await
        .unwrap();
    let key = wallet.record_key(&target).unwrap();
    s.w.dispatch
        .lock()
        .shared
        .records
        .get_mut(&key)
        .unwrap()
        .cert = Some(earlier.signed().clone());
    phone.refresh_identity().await.unwrap();
    for _ in 0..4 {
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "/directory".into(),
            after: 0,
        });
    }
    let directory_reads = |s: &Setup| {
        s.log()
            .iter()
            .filter(|line| line.contains("/directory"))
            .count()
    };
    let before = directory_reads(&s);
    for _ in 0..3 {
        phone.read_record(&target).await.unwrap();
    }
    assert_eq!(directory_reads(&s) - before, 1);
    assert!(phone.shared_record(&key).await.unwrap().is_none());
    s.w.clock.advance_ms(crate::app::SENDER_REREAD_MS);
    phone.read_record(&target).await.unwrap();
    assert_eq!(directory_reads(&s) - before, 2);
}

/// The wallet's honest write under its renewed certificate, served with the earlier one, a
/// proof that gives its version, and a view whose version the service raised, read by a
/// phone that holds only the earlier certificate while the directory fails: the write
/// names nobody, and the phone follows the version the proof gives, not the view's. The
/// record reads as not flagged, but as one whose current write the phone didn't take.
#[tokio::test]
async fn test_records_unnamed_write_follows_the_version_its_proof_gives() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    let taken = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!taken.not_taken && !taken.flagged);
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let proven = {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.cert = Some(earlier.signed().clone());
        let proven = held.state.version;
        held.state.version = RecordVersion::new(proven.generation, proven.version + 3);
        proven
    };
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    phone.take_events();
    phone.read_record(&target).await.unwrap();
    let told = phone
        .take_events()
        .iter()
        .filter(|e| matches!(e, AppEvent::WriteNotTaken { key: k } if *k == key))
        .count();
    assert_eq!(told, 1, "the protocol is told once");
    assert!(phone.flagged_writes().await.unwrap().is_empty());
    let held = phone.held_record(&key).await.unwrap().unwrap();
    assert_eq!(held.base(&key, &phone.state).0, proven);
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(ids(shared.content.value()), vec!["a"]);
    assert!(!shared.flagged);
    assert!(shared.not_taken);
}

/// The wallet's write served with its earlier certificate, which a renewal closed, and no
/// proof: nothing dates it, so the phone doesn't take it, names nobody, is told so, and
/// builds on its version. A later write the phone takes ends that.
#[tokio::test]
async fn test_records_undated_write_under_a_closed_renewal_is_not_taken_until_one_is() {
    let s = Setup::new();
    let mut phone = s.join("phone").await;
    let (mut wallet, target, key, earlier) = own_write_under_a_closed_renewal(&s).await;
    phone.refresh_identity().await.unwrap();
    phone.read_record(&target).await.unwrap();
    wallet
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    let (cert, proof) = {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        let kept = (held.cert.clone(), held.proof.clone());
        held.cert = Some(earlier.signed().clone());
        held.proof = None;
        kept
    };
    s.w.dispatch.fail_next(Fault::Unreachable {
        path: "/directory".into(),
        after: 0,
    });
    phone.take_events();
    phone.read_record(&target).await.unwrap();
    let told = phone
        .take_events()
        .iter()
        .filter(|e| matches!(e, AppEvent::WriteNotTaken { key: k } if *k == key))
        .count();
    assert_eq!(told, 1);
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(shared.not_taken && !shared.flagged, "{shared:?}");
    assert!(
        !shared.different_write_at_held_version,
        "the refused write is newer"
    );
    assert_eq!(ids(shared.content.value()), vec!["a"]);
    {
        let mut dispatch = s.w.dispatch.lock();
        let held = dispatch.shared.records.get_mut(&key).unwrap();
        held.cert = cert;
        held.proof = proof;
    }
    wallet
        .put_record(&target, &value(&["a", "b", "c"]), vec![])
        .await
        .unwrap();
    phone.read_record(&target).await.unwrap();
    let shared = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(!shared.not_taken, "{shared:?}");
    assert_eq!(ids(shared.content.value()), vec!["a", "b", "c"]);
}

/// A collection of the neutral protocol under a permanent policy naming no generation
/// (Dispatch spec 10.3.1).
fn kept_items() -> Collection {
    Collection::new(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    )
}

/// A setup whose protocol has [`items`] and [`kept_items`], with one record written in each
/// by the wallet and taken by the phone: the setup, the wallet, the phone, and the two
/// targets, the ordinary one first.
async fn with_kept_records() -> (Setup, App, App, RecordTarget, RecordTarget) {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let ordinary = s.target("n1");
    let kept = RecordTarget::new(kept_items(), b"n1");
    for target in [&ordinary, &kept] {
        wallet
            .put_record(target, &value(&["a"]), vec![])
            .await
            .unwrap();
    }
    phone.receive_known(None).await.unwrap();
    (s, wallet, phone, ordinary, kept)
}

#[tokio::test]
async fn test_permanent_delete_refused_before_it_is_sent() {
    let (s, mut wallet, _, ordinary, kept) = with_kept_records().await;
    let written = s.w.dispatch.applied().len();
    let error = wallet.delete_record(&kept, vec![]).await.unwrap_err();
    assert!(
        matches!(error, AppError::Refused(Refusal::Usage(_))),
        "{error:?}"
    );
    // Nothing was signed, kept or sent.
    assert_eq!(s.w.dispatch.applied().len(), written);
    assert!(wallet.kept_batches().await.unwrap().is_empty());
    // An ordinary record is deleted as before, and the permanent one is still written to.
    let deleted = wallet.delete_record(&ordinary, vec![]).await.unwrap();
    assert_eq!(deleted.content, RecordContent::Deleted);
    let changed = wallet
        .put_record(&kept, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    assert_eq!(ids(changed.content.value()), vec!["a", "b"]);
}

#[tokio::test]
async fn test_permanent_delete_a_dispatch_applied_raises_the_alarm() {
    let (s, mut writer, mut phone, ordinary, kept) = with_kept_records().await;
    // A faulty Dispatch applies the writer's deletes without the shape check: the ordinary
    // one is taken, the permanent one, which its proof shows applied, is a rollback.
    for target in [&ordinary, &kept] {
        let (_, OpKind::RecordPut(mut put)) =
            writer.record_op(target, Some(b"{}"), vec![]).await.unwrap()
        else {
            unreachable!()
        };
        put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
            &s.w.alice.scope_key(1, "sample-a"),
            &s.w.alice.public(),
            1,
            "sample-a",
            &put.key,
            b"",
        )
        .unwrap();
        let delete = OpKind::RecordPut(put);
        s.w.dispatch.skip_next_shape_check();
        s.w.dispatch.app_op(&app_keys("wallet"), delete).unwrap();
        let _ = phone.receive(None).await;
        let key = phone.record_key(target).unwrap();
        if target == &ordinary {
            assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(held.content, RecordContent::Deleted);
        } else {
            assert!(
                matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
                "{:?}",
                phone.alarm()
            );
        }
    }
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

#[tokio::test]
async fn test_permanent_proved_zero_base_delete_raises_the_alarm() {
    let (s, mut writer, mut phone, _, kept) = with_kept_records().await;
    let (_, OpKind::RecordPut(mut put)) =
        writer.record_op(&kept, Some(b"{}"), vec![]).await.unwrap()
    else {
        panic!("expected an update")
    };
    s.w.dispatch.drop_record(&put.key).unwrap();
    put.expected_version = RecordVersion::NONE;
    assert!(put.check_address().is_ok());
    put.value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &put.key,
        b"",
    )
    .unwrap();
    // The application is proved even though no compliant service accepts this shape.
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("wallet"),
                Some(writer.app_id()),
                OpKind::RecordPut(put),
            )
            .unwrap();
    let read = read_chained_record(&s, &mut phone, seq).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { reason })) if reason.contains("a delete at a permanent policy"))
    );
}

#[tokio::test]
async fn test_permanent_proved_recreate_precedes_the_create_grant() {
    let s = Setup::new();
    let target = split_role_target(&s);
    let mut creator = join_scoped(&s, "creator", &["sample-a", "sample-create"]).await;
    let mut editor = join_scoped(&s, "phone", &["sample-a", "sample-update"]).await;
    let created = creator
        .put_record(&target, &value(&["first"]), vec![])
        .await
        .unwrap();
    editor.read_record_fresh(&target).await.unwrap();
    let original = SignedOp::peek(&s.w.dispatch.record(&created.key).unwrap().op).unwrap();
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("phone"),
                Some(editor.app_id()),
                original.body().kind.clone(),
            )
            .unwrap();
    let read = read_chained_record(&s, &mut editor, seq).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { reason })) if reason.contains("a create over a permanent record"))
    );
}

#[tokio::test]
async fn test_permanent_absent_raises_the_alarm() {
    let (s, _, mut phone, ordinary, kept) = with_kept_records().await;
    let mut tablet = s.join("tablet").await;
    tablet.list_collection(&kept_items()).await.unwrap();
    let kept_key = tablet.record_key(&kept).unwrap();
    assert!(tablet.shared_record(&kept_key).await.unwrap().is_some());
    // An ordinary record the Dispatch no longer holds reads as not found.
    s.w.dispatch
        .drop_record(&phone.record_key(&ordinary).unwrap())
        .unwrap();
    let read = phone.read_record_fresh(&ordinary).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                reason: KeptReason::NotFound,
                ..
            }
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none());
    // A permanent one seen live in this generation is a rollback, at a read of the key and
    // at a listing that leaves it out.
    s.w.dispatch
        .drop_record(&phone.record_key(&kept).unwrap())
        .unwrap();
    assert!(phone.read_record_fresh(&kept).await.is_err());
    assert!(matches!(phone.alarm(), Some(Alarm::Rollback { .. })));
    assert!(tablet.list_collection(&kept_items()).await.is_err());
    assert!(matches!(tablet.alarm(), Some(Alarm::Rollback { .. })));
}

#[tokio::test]
async fn test_permanent_not_hosted_read_raises_no_alarm() {
    let (s, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    // The Dispatch lost the account with its mark: its signed `404` says it doesn't host the
    // identity, which says nothing of the record (Dispatch spec 12.7 step 5).
    s.w.dispatch.lose_account();
    s.w.dispatch.lose_mark();
    let read = phone.read_record_fresh(&kept).await;
    // The read keeps the copy, as for a Dispatch it couldn't reach: not a record not found.
    assert!(
        matches!(
            read,
            Ok(RecordRead::Kept {
                record: Some(_),
                reason: KeptReason::Unreachable(_),
            })
        ),
        "{read:?}"
    );
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

/// A setup where the phone holds a permanent record live, its own create, and its next
/// read finds in the feed the wallet's later write of it, under a certificate the phone never
/// holds, which a renewal then reduced: the phone judges that write by the record's view
/// (Dispatch wire 6.2 "Accepting a write" step 1). The setup, the phone and the record's key.
async fn unheld_write_at_a_kept_record() -> (Setup, App, [u8; 32]) {
    let s = Setup::new();
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), kept_items()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = s.join("phone").await;
    phone.receive_known(None).await.unwrap();
    let kept = RecordTarget::new(kept_items(), b"n1");
    phone
        .put_record(&kept, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&kept).unwrap();
    wallet.receive_known(None).await.unwrap();
    wallet
        .put_record(&kept, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    s.w.clock.advance_ms(DAY_MS);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    wallet.receive_known(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    (s, phone, key)
}

#[tokio::test]
async fn test_permanent_feed_write_judged_by_a_view_that_reads_absent_raises_the_alarm() {
    let (s, mut phone, key) = unheld_write_at_a_kept_record().await;
    // The Dispatch lets the record go after its feed showed the write: the view is a `404`
    // at an account it hosts.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: serde_json::Value::Null,
    });
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(read.is_err(), "{read:?}");
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

#[tokio::test]
async fn test_permanent_feed_write_judged_by_a_not_hosted_view_raises_no_alarm() {
    let (s, mut phone, key) = unheld_write_at_a_kept_record().await;
    // The view answered with the `404` saying the Dispatch doesn't host the identity: the
    // Dispatch is unreachable, and the record isn't absent.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(
        matches!(&read, Err(AppError::Dispatch(error)) if error.is_not_hosted()),
        "{read:?}"
    );
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    assert!(phone.shared_record(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn test_permanent_upload_reread_that_reads_absent_raises_the_alarm() {
    let (s, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    let changes = pubky_dispatch_core::recovery::UploadChanges {
        records: [key].into(),
        ..Default::default()
    };
    s.w.dispatch
        .chain_upload([9; 16], changes.to_value())
        .unwrap();
    // The read again answered with the `404` saying the Dispatch doesn't host the identity:
    // unreachable, so the record stays marked and nothing is absent.
    s.w.dispatch.fail_next(Fault::Error {
        path: "/records/".into(),
        code: ErrorCode::NotFound,
        current: pubky_dispatch_core::http::not_hosted_current(),
    });
    let before = s.log().len();
    phone.receive(None).await.unwrap();
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    // The Dispatch lets the record go: the next read again is a `404` at an account it hosts.
    s.w.dispatch.drop_record(&key).unwrap();
    let before = s.log().len();
    let read = phone.receive(None).await;
    assert!(read.is_err(), "{read:?}");
    assert_eq!(record_reads(&s.log()[before..]).len(), 1);
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

#[tokio::test]
async fn test_permanent_listing_of_another_collection_raises_no_alarm() {
    let (_, _, mut phone, _, kept) = with_kept_records().await;
    let key = phone.record_key(&kept).unwrap();
    assert!(phone.shared_record(&key).await.unwrap().is_some());
    // A listing of the ordinary collection covers every key, and lists none of the
    // permanent collection's: that says nothing of them.
    let listed = phone.list_collection(&items()).await;
    assert!(listed.is_ok(), "{listed:?}");
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
}

#[tokio::test]
async fn test_permanent_listing_across_pages_judges_each_page_by_its_range() {
    let (s, mut wallet, mut phone, _, kept) = with_kept_records().await;
    let mut targets = vec![kept];
    for natural in [b"n2", b"n3"] {
        let target = RecordTarget::new(kept_items(), natural);
        wallet
            .put_record(&target, &value(&["a"]), vec![])
            .await
            .unwrap();
        targets.push(target);
    }
    phone.receive(None).await.unwrap();
    let mut keys: Vec<[u8; 32]> = targets
        .iter()
        .map(|target| phone.record_key(target).unwrap())
        .collect();
    keys.sort_by_key(|key| pubky_dispatch_core::enc::b64(key));
    // One record to a page: each page covers the keys after the one before it, through its
    // own, and the records of the other pages are outside its range, on either side.
    s.w.dispatch.lock().max_page_bytes = 1;
    let pages = s.w.dispatch.lock().shared.listings;
    let mut listed = 0;
    loop {
        let page = phone.list_collection(&kept_items()).await.unwrap();
        listed += page.records;
        if !page.more {
            break;
        }
    }
    assert_eq!(listed, 3);
    assert_eq!(s.w.dispatch.lock().shared.listings - pages, 3);
    assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
    // The middle record gone: the page after the first covers its key without it.
    s.w.dispatch.drop_record(&keys[1]).unwrap();
    let mut outcome = Ok(());
    for _ in 0..3 {
        match phone.list_collection(&kept_items()).await {
            Ok(page) if page.more => {}
            Ok(_) => break,
            Err(error) => {
                outcome = Err(error);
                break;
            }
        }
    }
    assert!(outcome.is_err(), "{outcome:?}");
    assert!(
        matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
        "{:?}",
        phone.alarm()
    );
}

/// A signer can narrow the reader before its next feed call. The filtered page
/// keeps the held key, and the pending listing can discover the renewal even
/// when an earlier inbox item belongs to the protocol that owes the listing.
#[tokio::test]
async fn test_permanent_listing_waits_for_the_service_reader_across_load() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&till, &value(&["first"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_some());
    let id = wallet.app_id();
    let at = wallet.cursor();
    let earlier = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    s.peer
        .send_to(
            &s.w.dispatch,
            s.peer.apps()[0].cert.app_id(),
            "sample.note",
            json!({ "text": "before renewal" }),
            &[id],
        )
        .unwrap();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.config.page_size = 1;
    let page = wallet.list_collection(&family).await.unwrap();
    assert!(page.more);
    assert_eq!(wallet.cursor(), at);
    assert!(wallet.alarm().is_none());
    let config = wallet.config.clone();
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), config, id)
        .await
        .unwrap();
    let mut done = false;
    for _ in 0..12 {
        if !wallet.list_collection(&family).await.unwrap().more {
            done = true;
            break;
        }
    }
    assert!(done);
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(wallet.cursor(), at);
    assert!(wallet.alarm().is_none());
    assert_eq!(
        ids(wallet
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["first"]
    );
}

/// The narrow reader has never seen the till record. Its old empty range cannot
/// complete the wider inventory or let the owner pass the pending listing.
#[tokio::test]
async fn test_wider_record_reader_lists_from_the_start_before_delivering_after_load() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.items",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&till, &value(&["sale"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&till).unwrap();
    let empty = wallet.list_collection(&family).await.unwrap();
    assert_eq!(empty.records, 0);
    assert!(!empty.more);
    let calls = s.log().len();
    assert!(!wallet.list_collection(&family).await.unwrap().more);
    assert_eq!(
        s.log()[calls..]
            .iter()
            .filter(|call| call.contains("/directory"))
            .count(),
        0
    );
    assert!(wallet.shared_record(&key).await.unwrap().is_none());
    assert!(wallet.listing_owed().await.unwrap());
    let id = wallet.app_id();
    let at = wallet.cursor();
    let owner_at = wallet.told("sample");
    let earlier = wallet.cert().clone();
    s.w.clock.advance_ms(HOUR);
    let missed = s.w.dispatch.push_missed(1, START, START);
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    wallet.config.page_size = 1;
    let config = wallet.config.clone();
    drop(wallet);
    let mut wallet = App::load(s.env(), s.protocol.clone(), config, id)
        .await
        .unwrap();
    assert!(wallet.list_collection(&family).await.unwrap().more);
    let blocked = wallet.receive_known(None).await.unwrap();
    assert!(blocked.more);
    assert_eq!(wallet.cursor(), at);
    assert_eq!(wallet.told("sample"), owner_at);
    assert!(
        wallet
            .current_collection(&family, &blocked)
            .await
            .unwrap()
            .is_none()
    );
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    for _ in 0..16 {
        if wallet.cert().hash() == renewed.hash() {
            break;
        }
        assert!(wallet.list_collection(&family).await.unwrap().more);
    }
    let published = s.w.dispatch.app(&id).record.unwrap();
    let reader = AppRecord::verify(&published, &s.w.alice.public()).unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(reader.accepts("sample.note"));
    assert_eq!(wallet.cursor(), at);
    assert_eq!(wallet.told("sample"), owner_at);
    assert!(s.protocol.sample.missed.lock().unwrap().is_empty());
    let (_, note) = s
        .peer
        .send_to(
            &s.w.dispatch,
            s.peer.apps()[0].cert.app_id(),
            "sample.note",
            json!({ "text": "after the miss" }),
            &[id],
        )
        .unwrap();
    let mut current = None;
    for _ in 0..32 {
        let report = wallet.receive_known(None).await.unwrap();
        current = wallet.current_collection(&family, &report).await.unwrap();
        if current.is_some() && wallet.cursor().seq >= missed && handed(&s, &note.msg_id) == 1 {
            break;
        }
    }
    let current = current.expect("the wider inventory reached the end");
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert!(current.uncertain_keys.is_empty());
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(
        s.protocol
            .sample
            .missed
            .lock()
            .unwrap()
            .iter()
            .filter(|m| m.seq == missed)
            .count(),
        1
    );
    assert_eq!(handed(&s, &note.msg_id), 1);
    wallet.receive_known(None).await.unwrap();
    assert_eq!(handed(&s, &note.msg_id), 1);
}

/// A restored installation can gain its first readable collection before its
/// initial listing. Neither path may settle that listing under its old grant.
#[tokio::test]
async fn test_restored_receive_waits_for_the_first_readable_collection() {
    restored_first_readable_collection(false).await;
}

#[tokio::test]
async fn test_host_list_all_waits_for_the_first_readable_collection() {
    restored_first_readable_collection(true).await;
}

async fn restored_first_readable_collection(host: bool) {
    let s = Setup::new();
    let mut original = join_scoped(&s, "wallet", &["sample-c"]).await;
    let mut phone = s.join("phone").await;
    let target = s.target("sale");
    let key = phone
        .put_record(&target, &value(&["sale"]), vec![])
        .await
        .unwrap()
        .key;
    assert!(!original.list_collections().await.unwrap());
    assert!(original.shared_record(&key).await.unwrap().is_none());
    let backup = original.backup().await.unwrap();
    let earlier = original.cert().clone();
    let store = Arc::new(MemoryStore::new());
    let config = AppConfig {
        page_size: 1,
        ..World::config()
    };
    let mut restored = Box::pin(App::restore(
        s.env_on(store.clone()),
        s.protocol.clone(),
        config.clone(),
        &backup,
    ))
    .await
    .unwrap();
    let at = restored.cursor();
    let owner_at = restored.told("sample");
    s.w.clock.advance_ms(HOUR);
    let renewed = renewed_cert(&s, "wallet", &["sample-c", "sample-a"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    assert!(restored.listing_owed().await.unwrap());
    if host {
        assert!(restored.list_collections().await.unwrap());
    } else {
        let held = restored.receive_known(None).await.unwrap();
        assert!(held.more);
        assert!(
            restored
                .current_collection(&items(), &held)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(restored.listing_owed().await.unwrap());
    assert_eq!(restored.cursor(), at);
    assert_eq!(restored.told("sample"), owner_at);
    let id = restored.app_id();
    drop(restored);
    let mut restored = App::load(s.env_on(store), s.protocol.clone(), config, id)
        .await
        .unwrap();
    assert!(restored.listing_owed().await.unwrap());
    store_parts_for(&s, &renewed);
    let mut current = None;
    for _ in 0..32 {
        let report = restored.receive_known(None).await.unwrap();
        current = restored
            .current_collection(&items(), &report)
            .await
            .unwrap();
        if current.as_ref().is_some_and(|range| !range.live.is_empty()) {
            break;
        }
    }
    let current = current.expect("the newly readable collection reached its end");
    assert_eq!(
        current.live.iter().map(|r| r.key).collect::<Vec<_>>(),
        [key]
    );
    assert!(current.uncertain_keys.is_empty());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert!(!restored.listing_owed().await.unwrap());
    assert!(!restored.list_collections().await.unwrap());
}

#[tokio::test]
async fn test_permanent_listing_after_a_narrowing_raises_no_alarm() {
    let s = Setup::new();
    let family = Collection::with_sub_scopes(
        "sample.kept",
        Policy::new("sample-a", &["sample-a"]).permanent(None),
    );
    *s.protocol.collections.lock().unwrap() = Some(vec![family.clone()]);
    let mut wallet = join_scoped(&s, "wallet", &["sample-a:kiosk", "sample-a:till"]).await;
    let mut phone = s.join("phone").await;
    let till = RecordTarget::new(family.sub_scope("till").unwrap(), b"t1");
    phone
        .put_record(&till, &value(&["a"]), vec![])
        .await
        .unwrap();
    let key = phone.record_key(&till).unwrap();
    wallet.receive(None).await.unwrap();
    s.w.clock.advance_ms(3_000);
    wallet.receive(None).await.unwrap();
    assert!(wallet.shared_record(&key).await.unwrap().is_some());
    // A renewal drops `sample-a:till`: the listing leaves the record out, as any record
    // the wallet can't read.
    s.w.clock.advance_ms(HOUR);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a:kiosk"]);
    store_parts_for(&s, &renewed);
    renewal_another_device_took(&s, &earlier, &renewed);
    for _ in 0..3 {
        wallet.receive(None).await.unwrap();
        if wallet.cert().hash() == renewed.hash() {
            break;
        }
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    let listed = wallet.list_collection(&family).await;
    assert!(listed.is_ok(), "{listed:?}");
    assert!(wallet.alarm().is_none(), "{:?}", wallet.alarm());
}

#[tokio::test]
async fn test_permanent_create_over_a_record_seen_live_raises_the_alarm() {
    let (s, _, mut phone, ordinary, kept) = with_kept_records().await;
    let mut tablet = s.join("tablet").await;
    // A Dispatch that lets each record go takes another app's create at `{0, 0}` in its
    // place: taken for an ordinary record, a rollback for a permanent one seen live.
    for target in [&ordinary, &kept] {
        let key = phone.record_key(target).unwrap();
        s.w.dispatch.drop_record(&key).unwrap();
        tablet
            .put_record(target, &value(&["a", "b"]), vec![])
            .await
            .unwrap();
        let _ = phone.receive(None).await;
        if target == &ordinary {
            assert!(phone.alarm().is_none(), "{:?}", phone.alarm());
            let held = phone.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(ids(held.content.value()), vec!["a", "b"]);
        } else {
            assert!(
                matches!(phone.alarm(), Some(Alarm::Rollback { .. })),
                "{:?}",
                phone.alarm()
            );
        }
    }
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
    writer
        .put_record(&target, &value(&["trusted"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    s.protocol
        .hold_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let deleted = writer.delete_record(&target, vec![]).await.unwrap();
    read_on(&mut writer).await;
    (writer, reader, target, deleted.version.version)
}

#[tokio::test]
async fn test_record_put_back_release_from_prior_wait_notice_respects_its_delete() {
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let first = reader
        .receive(None)
        .await
        .unwrap()
        .events
        .into_iter()
        .find_map(|e| match e {
            AppEvent::PutBackWaits {
                key,
                item_hash,
                generation,
                version,
                ..
            } => Some((key, item_hash, RecordVersion::new(generation, version))),
            _ => None,
        })
        .unwrap();
    writer
        .put_record(&target, &value(&["trusted", "next"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    writer.delete_record(&target, vec![]).await.unwrap();
    let second = reader
        .receive(None)
        .await
        .unwrap()
        .events
        .into_iter()
        .find_map(|e| match e {
            AppEvent::PutBackWaits {
                key,
                item_hash,
                generation,
                version,
                ..
            } => Some((key, item_hash, RecordVersion::new(generation, version))),
            _ => None,
        })
        .unwrap();
    assert_eq!(first.0, second.0);
    assert_ne!(first.1, second.1);
    assert!(
        reader
            .unacknowledged_events_for("sample")
            .await
            .unwrap()
            .iter()
            .any(|e| matches!(e,AppEvent::PutBackWaits{item_hash,..} if *item_hash==first.1))
    );
    assert!(
        reader
            .release_put_back(&first.0, first.2, &first.1)
            .await
            .is_err()
    );
    assert!(replacement_at(&reader, &second.0).is_some());
    assert!(
        reader
            .release_put_back(&second.0, first.2, &second.1)
            .await
            .is_err()
    );
    assert!(
        reader
            .release_put_back(&second.0, second.2, &second.1)
            .await
            .is_err()
    );
    s.protocol
        .hold_deletes
        .store(false, std::sync::atomic::Ordering::SeqCst);
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    reader
        .release_put_back(&second.0, second.2, &second.1)
        .await
        .unwrap();
    assert!(replacement_at(&reader, &second.0).is_none());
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

/// A loss that has ended owes the listing of every collection: the next read makes it, once,
/// whether a read or the host's call ran the steps, and a read that ran them says that there
/// is more to do (Dispatch spec 12.6 step 4, 8.3).
#[tokio::test]
async fn test_provider_loss_lists_the_collections_again_once() {
    for by_call in [false, true] {
        let s = Setup::new();
        let other = Collection::new("sample.other", Policy::new("sample-a", &["sample-a"]));
        let collections = vec![items(), other];
        *s.protocol.collections.lock().unwrap() = Some(collections.clone());
        let mut app = s.join("wallet").await;
        app.put_record(&s.target("kept"), &value(&["a"]), vec![])
            .await
            .unwrap();
        app.receive(None).await.unwrap();

        let next = lose_to_another_service(&s);
        app.refresh_identity().await.unwrap();
        if by_call {
            app.follow_provider().await.unwrap();
        } else {
            assert!(app.receive(None).await.unwrap().more);
        }
        assert!(app.recovery_info().await.unwrap().unwrap().steps_done);
        assert!(app.listing_owed().await.unwrap(), "by_call {by_call}");
        assert!(!app.may_tell("sample"), "by_call {by_call}");

        let report = app.receive(None).await.unwrap();
        assert!(!report.more, "by_call {by_call}");
        assert!(!app.listing_owed().await.unwrap(), "by_call {by_call}");
        for collection in &collections {
            let current = app.current_collection(collection, &report).await.unwrap();
            assert!(current.is_some(), "by_call {by_call}: {collection:?}");
        }
        let listed = next.lock().shared.listings;
        assert!(listed > 0);
        for _ in 0..2 {
            app.receive(None).await.unwrap();
        }
        assert_eq!(next.lock().shared.listings, listed, "by_call {by_call}");
    }
}

#[tokio::test]
async fn test_record_put_back_provider_loss_ends_the_hold() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_some());
    lose_to_another_service(&s);
    reader.refresh_identity().await.unwrap();
    // Ended in the loss's own commit: a follow without a read leaves no hold.
    reader.follow_provider().await.unwrap();
    assert!(reader.state.put_backs.is_empty());
    reader.receive(None).await.unwrap();
    assert!(reader.state.put_backs.is_empty());
    // The owner is told the wait ended, whether or not a replacement was signed.
    assert!(
        reader
            .unacknowledged_events_for("sample")
            .await
            .unwrap()
            .iter()
            .any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, reason, .. }
                if *k == key && reason == "provider_loss")
            )
    );
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A protocol beside [`ItemsProtocol`] that takes missed items alone.
#[derive(Default)]
struct Beside {
    /// The `seq` of each missed item it took, in order.
    missed: Mutex<Vec<u64>>,
    /// The `seq` of the missed item whose call fails.
    failing: Mutex<Option<u64>>,
}

impl Protocol for Beside {
    fn name(&self) -> String {
        "beside".into()
    }

    fn has_keys(&self, _: &str) -> bool {
        false
    }

    fn sent_between_own_apps(&self, _: &str) -> bool {
        false
    }

    fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
        Err("beside: takes no messages".into())
    }

    fn accepts(&self, _: &AppCert) -> Vec<String> {
        Vec::new()
    }

    fn check_body(&self, _: &crate::app::ReceivedMessage) -> Result<(), String> {
        Err("beside: takes no messages".into())
    }

    fn resend_needed(
        &self,
        _: &crate::app::ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        Ok(Vec::new())
    }

    fn missed(&self, missed: &MissedEntries) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        if *self.failing.lock().unwrap() == Some(missed.seq) {
            return Err(crate::error::StoreError::Unavailable.into());
        }
        self.missed.lock().unwrap().push(missed.seq);
        Ok(Vec::new())
    }
}

/// Reads until one says there is no more to read: how many it took.
async fn read_to_the_end(app: &mut App) -> usize {
    for reads in 1..50 {
        if !app.receive(None).await.unwrap().more {
            return reads;
        }
    }
    panic!("the reads don't end");
}

/// A protocol that lacks a call from before a provider loss stands in the lost sequence, at a
/// higher `seq` than any item since. That is no place in the current sequence: the other protocol
/// is told every item of it, in order, also while a hold bounds the cursor (Dispatch spec 8.3,
/// 10.3). The app may not read the lists: the gap that a loss leaves in the deny list would hold
/// every protocol until the call is taken.
#[tokio::test]
async fn test_receive_after_a_loss_tells_every_item_beside_a_call_from_before() {
    let s = Setup::new();
    let beside = Arc::new(Beside::default());
    let mut writer = s.join("wallet").await;
    let protocols = crate::app::ProtocolSet::new(vec![
        s.protocol.clone() as Arc<dyn Protocol>,
        beside.clone() as Arc<dyn Protocol>,
    ])
    .unwrap();
    let config = AppConfig {
        page_size: 1,
        ..World::config()
    };
    let mut permissions = ALL_PERMISSIONS.to_vec();
    permissions.retain(|permission| *permission != Permission::ListsRead);
    let request = s.approve(&app_keys("phone"), &permissions);
    let reader = App::join(s.env(), protocols, config, request);
    let mut reader = Box::pin(reader).await.unwrap();
    let now = s.w.clock.now_ms();
    let mut lacked = 0;
    for _ in 0..40 {
        lacked = s.w.dispatch.push_missed(1, now, now);
    }
    *beside.failing.lock().unwrap() = Some(lacked);
    read_to_the_end(&mut reader).await;
    assert_eq!(reader.told("beside"), (1, lacked - 1));

    let next = lose_to_another_service(&s);
    for app in [&mut writer, &mut reader] {
        app.refresh_identity().await.unwrap();
        app.follow_provider().await.unwrap();
        read_to_the_end(app).await;
    }
    let target = s.target("protected");
    writer
        .put_record(&target, &value(&["trusted"]), vec![])
        .await
        .unwrap();
    read_to_the_end(&mut reader).await;
    s.protocol
        .hold_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    writer.delete_record(&target, vec![]).await.unwrap();
    read_to_the_end(&mut reader).await;
    assert_ne!(reader.put_back_limit(None), u64::MAX);
    assert_eq!(reader.cursor().generation, 2);

    s.protocol.sample.missed.lock().unwrap().clear();
    beside.missed.lock().unwrap().clear();
    let later: Vec<_> = (0..10).map(|_| next.push_missed(1, now, now)).collect();
    assert!(later.iter().all(|seq| *seq < lacked - 1));
    assert!(read_to_the_end(&mut reader).await > 1);
    let told: Vec<_> = {
        let missed = s.protocol.sample.missed.lock().unwrap();
        missed.iter().map(|missed| missed.seq).collect()
    };
    assert_eq!(told, later);
    assert_eq!(reader.told("beside"), (1, lacked - 1));
    assert!(beside.missed.lock().unwrap().is_empty());
    // It is told all of them too, once it takes the call.
    *beside.failing.lock().unwrap() = None;
    read_to_the_end(&mut reader).await;
    assert_eq!(
        *beside.missed.lock().unwrap(),
        [&[lacked], &later[..]].concat()
    );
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

fn ended_by_generation(events: &[AppEvent], key: &[u8; 32]) -> bool {
    ended_by_generation_count(events, key) > 0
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

/// A reader that hadn't read the delete when the generation changed reads it as an item
/// of the earlier generation: its wait ends at its observation, told once, and once every
/// cursor passed the delete and the Dispatch forgot it, no alarm follows (Dispatch spec 10.3).
async fn delete_first_read_after_the_change(
    change: impl FnOnce(&Setup) -> Arc<crate::testing::ScriptedDispatch>,
) {
    let s = Setup::new();
    let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let next = change(&s);
    let mut events = read_put_back_events(&mut reader, 6).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1, "{events:?}");
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if *k == key))
    );
    assert!(replacement_at(&reader, &key).is_none());
    reader.flush_cursor().await.unwrap();
    assert!(next.app(&reader.app_id()).cursor >= deleted);
    assert!(
        !next.lock().shared.records.contains_key(&key),
        "the delete is forgotten"
    );
    events.extend(read_put_back_events(&mut reader, 3).await);
    assert!(reader.alarm().is_none(), "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1, "{events:?}");
}

#[tokio::test]
async fn test_record_put_back_key_change_before_the_delete_is_read_ends_at_its_observation() {
    Box::pin(delete_first_read_after_the_change(change_the_key_in_place)).await;
}

#[tokio::test]
async fn test_record_put_back_frozen_move_before_the_delete_is_read_ends_at_its_observation() {
    Box::pin(delete_first_read_after_the_change(move_frozen)).await;
}

#[tokio::test]
async fn test_record_put_back_hold_of_an_earlier_generation_met_by_a_try_ends() {
    // However one came to stand, a hold of an earlier generation is ended by the first try
    // that meets it, its owner told.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap().clone();
    reader.state.meta.generation += 1;
    reader.try_put_back(hold).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    assert_eq!(
        ended_by_generation_count(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key
        ),
        1
    );
}

#[tokio::test]
async fn test_record_put_back_observing_hold_of_an_earlier_generation_ends_at_its_observation() {
    // A hold whose owner hasn't saved its first observation is left as it is by the
    // generation change, which writes nothing for it: the owner takes the deletion's
    // evidence, and its answer ends the wait.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    reader.state.put_backs.get_mut(&id).unwrap().observing = true;
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader.end_earlier_put_backs(&mut tx).await.unwrap();
    assert!(tx.is_empty());
    let hold = replacement_at(&reader, &key).unwrap().clone();
    assert!(hold.observing);
    let mut tx = reader.tx().unwrap();
    reader.take_put_back_observation(hold, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(ended_by_generation_count(&events, &key), 1);
}

#[tokio::test]
async fn test_record_put_back_observing_hold_with_a_sent_replacement_ends_at_its_next_try() {
    // With a replacement sent, the owner's answer keeps the hold for its next try, which
    // ends it, keeping the replacement for its answer and naming it to the owner.
    Box::pin(async {
        let (_s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        reader.state.put_backs.get_mut(&id).unwrap().observing = true;
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        assert!(tx.is_empty());
        let hold = replacement_at(&reader, &key).unwrap().clone();
        let mut tx = reader.tx().unwrap();
        reader.take_put_back_observation(hold, &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
        let hold = replacement_at(&reader, &key).unwrap().clone();
        assert!(!hold.observing);
        reader.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == batch_id)
            ),
            "{events:?}"
        );
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_unsent_replacement_at_an_earlier_observation_ends_with_it() {
    // A replacement signed and never sent goes with the wait an earlier-generation
    // observation ends: the owner is told it ended, not that it waits.
    Box::pin(async {
        let (_s, mut reader, _, _, key, _) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        let held = reader.state.put_backs.get_mut(&id).unwrap();
        held.pending.as_mut().unwrap().kept_ms = None;
        held.cursor_generation = None;
        held.observing = true;
        let waits = |events: &[AppEvent]| {
            events
                .iter()
                .filter(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if *k == key))
                .count()
        };
        let waits_before = waits(&reader.unacknowledged_events_for("sample").await.unwrap());
        reader.state.meta.generation += 1;
        let hold = replacement_at(&reader, &key).unwrap().clone();
        let mut tx = reader.tx().unwrap();
        reader.take_put_back_observation(hold, &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(ended_by_generation_count(&events, &key), 1);
        assert_eq!(waits(&events), waits_before);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacement_sent_past_the_window_is_dropped_in_the_change() {
    // Past the window in which an answer decides, the change itself drops the replacement:
    // it takes no kept-batch room and reads as dropped at once.
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        s.w.clock.advance_ms(31 * DAY_MS);
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_held_cursor_ahead_of_a_sent_move_still_tells() {
    // The move a replacement's first send carried is counted as sent, no further: a
    // service cursor past it, moved by another instance, is still told as ahead (Dispatch
    // spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, _) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        let events = read_put_back_events(&mut reader, 4).await;
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { .. })),
            "{events:?}"
        );
        let me = reader.app_id();
        let position = reader.cursor().seq.max(reader.state.cursor.sent);
        for n in 0..4 {
            super::moves::note_at(&s.w, &changed, me, &format!("later {n}"));
        }
        changed.move_cursor(me, position + 3).unwrap();
        let events = read_put_back_events(&mut reader, 2).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { held, .. }
                if *held == position + 3)),
            "{events:?}"
        );
    })
    .await;
}

/// A replacement sent at generation 1, its answer lost or never given as `fault` says,
/// then a frozen move: the import answers its resend, and `expected` is what became of it.
async fn frozen_move_settles(fault: Vec<Fault>, applied: bool) {
    let (s, mut reader, _, _, key, batch_id) = replacement_sent(fault).await;
    let next = move_frozen(&s);
    let events = read_put_back_events(&mut reader, 6).await;
    assert_eq!(reader.cursor().generation, 2, "{events:?}");
    assert!(replacement_at(&reader, &key).is_none());
    reader.flush_cursor().await.unwrap();
    let status = reader.kept_batch(batch_id).await.unwrap();
    if applied {
        assert!(
            matches!(status, Some(crate::app::KeptBatchStatus::Applied { .. })),
            "{status:?}"
        );
    } else {
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Refused { code },
                    ..
                }) if code == "stale_generation"
            ),
            "{status:?}"
        );
    }
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. })),
        "{events:?}"
    );
    assert!(!next.applied().iter().any(|op| op.body().generation == 2
        && matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key)));
}

#[tokio::test]
async fn test_record_put_back_frozen_move_import_answers_an_applied_replacement() {
    Box::pin(frozen_move_settles(
        vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ],
        true,
    ))
    .await;
}

#[tokio::test]
async fn test_record_put_back_frozen_move_import_refuses_a_replacement_never_applied() {
    Box::pin(frozen_move_settles(
        vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }],
        false,
    ))
    .await;
}

#[tokio::test]
async fn test_record_put_back_staged_replacement_survives_a_second_key_change_unchanged() {
    // Kept at the first change, its resend unanswered there, the replacement goes on
    // unchanged through a second: never signed again, and its owner told once.
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let second = change_the_key_in_place(&s);
        for _ in 0..4 {
            second.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 2);
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
        let third = change_the_key_again(&s, &second, 3);
        let events = read_put_back_events(&mut reader, 6).await;
        assert_eq!(reader.cursor().generation, 3, "{events:?}");
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Refused { code },
                    ..
                }) if code == "stale_generation"
            ),
            "{status:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. })),
            "{events:?}"
        );
        assert!(
            !third
                .applied()
                .iter()
                .any(|op| matches!(&op.body().kind, OpKind::RecordPut(put) if put.key == key))
        );
        assert_eq!(
            ended_by_generation_count(
                &reader.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_loss_after_a_key_change_drops_the_staged_replacement() {
    // A loss right after a key change: the replacement kept there is dropped, of unknown
    // outcome, the owner told no second time, and the cursor's sent move goes with the
    // lost sequence (Dispatch spec 12.6).
    use super::moves::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        let second = change_the_key_in_place(&s);
        for _ in 0..4 {
            second.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 2);
        // The move its first send carried is kept with the batch.
        assert!(
            reader
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
        );
        s.w.clock.advance_ms(60_000);
        let signing = next_key();
        let next = crate::testing::ScriptedDispatch::recovering(
            &s.w.alice,
            signing.to_bytes(),
            Arc::clone(&s.w.clock),
            3,
            2,
        )
        .unwrap();
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
            3,
            Some(2),
        );
        second.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 3);
        assert_eq!(reader.state.cursor.sent, 0);
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        let ended = events
            .iter()
            .filter(|e| matches!(e, AppEvent::PutBackRefused { key: k, .. } if *k == key))
            .count();
        assert_eq!(ended, 1, "{events:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_owner_writes_back_over_a_delete_not_forgotten() {
    // Another current app hasn't passed the delete, so the Dispatch still holds it: the
    // owner's write after the end builds on that delete and lands at generation 2.
    let s = Setup::new();
    let _idle = s.join("tablet").await;
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let changed = change_the_key_in_place(&s);
    let events = read_put_back_events(&mut reader, 4).await;
    assert!(ended_by_generation(&events, &key), "{events:?}");
    assert!(changed.lock().shared.records.contains_key(&key));
    let written = reader
        .put_record(&target, &value(&["trusted"]), vec![])
        .await
        .unwrap();
    assert_eq!(written.version.generation, 2);
}

#[tokio::test]
async fn test_record_put_back_restored_hold_ends_once_at_a_key_change() {
    // A backup taken while the hold stood, restored onto another store: the key change
    // ends the hold, and the delete the restored feed shows again starts no second wait.
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_some());
        let backup = reader.backup().await.unwrap();
        drop(reader);
        let mut restored = App::restore(
            s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &backup,
        )
        .await
        .unwrap();
        let changed = change_the_key_in_place(&s);
        let mut events = read_put_back_events(&mut restored, 6).await;
        assert_eq!(restored.cursor().generation, 2, "{events:?}");
        assert!(replacement_at(&restored, &key).is_none());
        restored.flush_cursor().await.unwrap();
        assert!(changed.app(&restored.app_id()).cursor >= deleted);
        events.extend(read_put_back_events(&mut restored, 3).await);
        assert!(restored.alarm().is_none(), "{events:?}");
        assert_eq!(
            ended_by_generation_count(
                &restored.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1,
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_backup_in_place_ends_an_older_store_hold() {
    // A backup of generation 2 restored in place over a store still at generation 1 with
    // a hold: the merged hold of the earlier generation ends at the first read, with no
    // alarm (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, _) = newer_backup_in_place(false, false, false, false).await;
        let events = read_put_back_events(&mut restored, 4).await;
        assert!(replacement_at(&restored, &key).is_none(), "{events:?}");
        assert!(
            restored
                .reader()
                .scan_raw(super::super::put_back::PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(restored.alarm().is_none(), "{events:?}");
        // Told twice: the plain backup carries the first refusal, and the older store's hold
        // it merged in ends again. Duty events are delivered at least once, and the owner's
        // conditional write can't apply twice.
        assert_eq!(
            ended_by_generation_count(
                &restored.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            2
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_layered_backup_in_place_after_a_loss_keeps_the_hold_to_end_it() {
    // A layered backup holds a waiting hold and its owner's receipt; the store learned of a
    // provider loss that ends that hold's generation. The restore in place drops the
    // backup's copy for the loss, merges the store's back, and the loss ends it, told
    // (Dispatch spec 10.3).
    use super::moves::{NEXT, next_key, publish_at};
    use std::sync::atomic::Ordering::SeqCst;
    Box::pin(async {
        let s = Setup::new();
        s.protocol.prepare_with_receipt.store(true, SeqCst);
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let id = replacement_at(&reader, &key).unwrap().observation.id();
        assert!(reader.state.deletion_receipts.contains_key(&id));
        let backup = reader.backup_layered().await.unwrap();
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
        reader.refresh_identity().await.unwrap();
        drop(reader);
        let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup)
            .await
            .unwrap();
        assert!(replacement_at(&restored, &key).is_some());
        restored.refresh_identity().await.unwrap();
        let _ = restored.follow_provider().await;
        let _ = read_put_back_events(&mut restored, 2).await;
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, reason, .. }
                if *k == key && reason == "provider_loss")
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_layered_backup_in_place_names_a_replacement_the_store_sent() {
    // The older store sent a replacement the backup never saw: its hold is merged back, so
    // its end names that replacement, which stays tracked (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, sent) = newer_backup_in_place(true, false, true, false).await;
        let sent = sent.unwrap();
        let _ = read_put_back_events(&mut restored, 4).await;
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
        assert!(restored.kept_batch(sent).await.unwrap().is_some());
    })
    .await;
}

/// A multi-device reader whose hold of generation 1 has a replacement sent, unanswered,
/// and its owner's observation still owed when the key changes in place, with the record
/// written again in generation 1 after the delete: the change leaves the hold as it is, and
/// the next read meets that successor before any try.
async fn successor_after_a_change(publish: bool) -> (Setup, App, [u8; 32], [u8; 16]) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    reader.set_multi_device(true).await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    for _ in 0..8 {
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    let _ = reader.receive_known(None).await;
    s.w.dispatch.lock().faults.clear();
    let pending = replacement_at(&reader, &key)
        .and_then(|hold| hold.pending.clone())
        .unwrap();
    assert!(pending.kept_ms.is_some());
    let sent = crate::client::Batch::from_body(pending.body)
        .unwrap()
        .id()
        .unwrap();
    s.protocol.publish_records.store(publish, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    let id = reader.app_id();
    drop(reader);
    let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    writer
        .put_record(&target, &value(&["trusted", "later"]), vec![])
        .await
        .unwrap();
    read_on(&mut writer).await;
    let hold_id = replacement_at(&reader, &key).unwrap().observation.id();
    let mut hold = reader.state.put_backs.get(&hold_id).unwrap().clone();
    hold.observing = true;
    let mut tx = reader.tx().unwrap();
    reader.keep_put_back(hold, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    let changed = change_the_key_in_place(&s);
    for _ in 0..12 {
        changed.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    reader.refresh_identity().await.unwrap();
    let _ = reader.follow_provider().await;
    changed.lock().faults.clear();
    let id = reader.app_id();
    drop(reader);
    let reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(reader.state.meta.generation, 2);
    assert!(replacement_at(&reader, &key).is_some_and(|hold| hold.observing));
    // One read lists the collections again and stops before the feed.
    let mut reader = reader;
    changed.fail_next(Fault::Unreachable {
        path: "feed".into(),
        after: 0,
    });
    let _ = reader.receive_known(None).await;
    changed.lock().faults.clear();
    assert!(replacement_at(&reader, &key).is_some());
    (s, reader, key, sent)
}

#[tokio::test]
async fn test_record_put_back_change_left_hold_meets_a_successor_to_merge() {
    // The owner would merge the successor: nothing is signed against the earlier
    // generation, the reads go on, and the hold ends, naming its replacement (Dispatch spec
    // 10.3).
    Box::pin(async {
        let (_s, mut reader, key, sent) = successor_after_a_change(true).await;
        let _ = read_put_back_events(&mut reader, 4).await;
        reader.receive(None).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_change_left_hold_meets_a_successor_to_wait_for() {
    // The owner would wait for the successor: no wait is told for a hold that can only
    // end, and its end names its replacement (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut reader, key, sent) = successor_after_a_change(false).await;
        let told = waits_count(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key,
        );
        let _ = read_put_back_events(&mut reader, 4).await;
        reader.receive(None).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let events = reader.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), told, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_earlier_generation_successor_to_merge_ends_the_hold() {
    // The feed shows a successor of the delete's own generation to a hold the restore
    // merged in, one of an earlier generation: the owner isn't asked to merge, nothing is
    // signed against that generation, and the hold ends, the reads going on (Dispatch spec
    // 10.3).
    use std::sync::atomic::Ordering::SeqCst;
    Box::pin(async {
        let (s, mut restored, key, _) = newer_backup_in_place(false, true, true, true).await;
        s.protocol.publish_records.store(true, SeqCst);
        let _ = read_put_back_events(&mut restored, 4).await;
        restored.receive(None).await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert!(ended_by_generation(&events, &key), "{events:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_earlier_generation_successor_to_wait_for_tells_no_wait() {
    // The same successor, the owner answering it would wait: no wait is told for a hold
    // that can only end, and its end names the replacement the store sent (Dispatch spec
    // 10.3).
    Box::pin(async {
        let (_s, mut restored, key, sent) = newer_backup_in_place(false, true, true, true).await;
        let sent = sent.unwrap();
        let _ = read_put_back_events(&mut restored, 4).await;
        restored.receive(None).await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(b), .. }
                if *k == key && *b == sent)
            ),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_newer_backup_in_place_tells_no_wait_for_an_older_store_hold() {
    // The older store's hold, merged in by the restore, can only end: its wait isn't told
    // again (Dispatch spec 10.3).
    Box::pin(async {
        let (_s, mut restored, key, _) = newer_backup_in_place(false, true, false, false).await;
        assert!(replacement_at(&restored, &key).is_some());
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        let events = read_put_back_events(&mut restored, 4).await;
        assert!(replacement_at(&restored, &key).is_none(), "{events:?}");
        let events = restored.unacknowledged_events_for("sample").await.unwrap();
        assert_eq!(waits_count(&events, &key), 0, "{events:?}");
        assert_eq!(ended_by_generation_count(&events, &key), 1);
    })
    .await;
}

/// A backup of generation 2, layered or plain, restored in place over a store still at
/// generation 1 with a hold, followed without a read: the backup's cursor is still behind
/// the delete, so the restore keeps the older store's hold beside it. With `ack`, every
/// event told before each backup is acknowledged. With `fork_sends`, the older store sends a
/// replacement first, left unanswered: its batch ID is returned. With `successor`, the record
/// is written again in generation 1, after the delete, before the key changes.
async fn newer_backup_in_place(
    layered: bool,
    ack: bool,
    fork_sends: bool,
    successor: bool,
) -> (Setup, App, [u8; 32], Option<[u8; 16]>) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    if ack {
        ack_all(&mut reader).await;
    }
    let older = reader.backup().await.unwrap();
    // The older store is this state of the reader's own, which registers no key.
    let me = reader.app_id();
    let other = put_back(&entries(&s.w.store, &me), &me);
    let mut copy = App::load(
        s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        me,
    )
    .await
    .unwrap();
    assert!(replacement_at(&copy, &key).is_some());
    if ack {
        ack_all(&mut copy).await;
    }
    let mut sent = None;
    if fork_sends {
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = copy.receive_known(None).await;
        let pending = replacement_at(&copy, &key)
            .and_then(|hold| hold.pending.clone())
            .unwrap();
        assert!(pending.kept_ms.is_some());
        sent = crate::client::Batch::from_body(pending.body).unwrap().id();
        s.w.dispatch.lock().faults.clear();
        s.protocol.publish_records.store(false, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
    }
    drop(copy);
    if successor {
        writer
            .put_record(&target, &value(&["trusted", "later"]), vec![])
            .await
            .unwrap();
        read_on(&mut writer).await;
    }
    change_the_key_in_place(&s);
    reader.refresh_identity().await.unwrap();
    reader.follow_provider().await.unwrap();
    assert_eq!(reader.cursor().generation, 2);
    if ack {
        ack_all(&mut reader).await;
    }
    let newer = if layered {
        reader.backup_layered().await.unwrap()
    } else {
        reader.backup().await.unwrap()
    };
    assert!(newer.cursor.seq < replacement_at_seq(&older, &key));
    let restored = App::restore(
        s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &newer,
    )
    .await
    .unwrap();
    (s, restored, key, sent)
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

fn replacement_at_seq(backup: &crate::app::AppBackup, key: &[u8; 32]) -> u64 {
    backup
        .put_backs
        .iter()
        .find(|hold| hold.observation.key == *key)
        .map(|hold| hold.observation.seq)
        .unwrap()
}

#[tokio::test]
async fn test_record_put_back_ended_wait_keeps_a_receipt_of_its_delete() {
    // An ended wait keeps a receipt of its delete, at a generation change and at an
    // observation alike: a feed page or a view that shows the same delete again starts no
    // second wait (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let id = hold.observation.id();
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader.end_earlier_put_backs(&mut tx).await.unwrap();
    reader.commit(tx).await.unwrap();
    assert!(reader.state.deletion_receipts.contains_key(&id));
    // The same delete observed again, its receipt gone: ended at the observation, which
    // keeps the receipt again.
    let mut tx = reader.tx().unwrap();
    reader.retire_deletion_receipts(key, None, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.deletion_receipts.contains_key(&id));
    let observed = reader.deletion_hold(hold.observation);
    let mut tx = reader.tx().unwrap();
    reader.take_put_back_observation(observed, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    assert!(reader.state.deletion_receipts.contains_key(&id));
    assert!(replacement_at(&reader, &key).is_none());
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
    s.protocol
        .hold_deletes
        .store(false, std::sync::atomic::Ordering::SeqCst);
    s.protocol
        .publish_records
        .store(true, std::sync::atomic::Ordering::SeqCst);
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

#[tokio::test]
async fn test_record_put_back_key_change_settles_an_applied_replacement_by_its_proofs() {
    // Applied at generation 1, its answer lost: sent again unchanged after the key change,
    // the original proofs answer it, and the record keeps the replacement (Dispatch spec 12.5
    // "Kept batches").
    Box::pin(async {
        let (s, mut reader, target, _, key, batch_id) =
            // The read stops before the feed shows the write.
            replacement_sent(vec![
                Fault::LoseAnswer { path: "ops".into() },
                Fault::Unreachable {
                    path: "feed".into(),
                    after: 0,
                },
            ])
            .await;
        // Its first send carried the cursor move through the delete.
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        let events = read_put_back_events(&mut reader, 4).await;
        // The service's cursor is the one the app itself sent: nothing ahead, nothing
        // missed (Dispatch spec 8.3).
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::HeldCursorAhead { .. } | AppEvent::Missed { .. }
            )),
            "{events:?}"
        );
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
            if *k == key && *id == batch_id)
            ),
            "{events:?}"
        );
        reader.flush_cursor().await.unwrap();
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(status, Some(crate::app::KeptBatchStatus::Applied { .. })),
            "{status:?}"
        );
        assert_eq!(changed.applied().len(), applied);
        let RecordRead::Fresh(current) = reader.read_record_fresh(&target).await.unwrap() else {
            panic!("expected the replacement")
        };
        assert_eq!(current.version.generation, 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_full_kept_batches_drop_the_replacement_and_the_move_goes_on() {
    // A replacement the kept batches have no room for is dropped, of unknown outcome: the
    // move never waits on room.
    use super::moves::{NEXT, freeze_for, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let n_key = next_key();
        s.w.dispatch.freeze(&freeze_for(&s.w, &n_key, 2)).unwrap();
        // While frozen every batch is kept: fill what kept batches may take, largest first.
        let mut n = 0u32;
        let mut size = (7 << 20) / 2;
        while size >= 16 {
            let mut pubky = [40u8; 32];
            pubky[..4].copy_from_slice(&n.to_le_bytes());
            n += 1;
            let batch = crate::app::OpBatch::for_protocol("sample")
                .op(OpKind::AllowPut {
                    pubky,
                    reason: PeerReason::Kept,
                })
                .local(crate::app::LocalWrite::Put {
                    key: format!("big/{n}").into_bytes(),
                    value: vec![1u8; size],
                });
            if let Err(AppError::Refused(crate::app::Refusal::NotNow(why))) =
                reader.submit_batch(batch).await
                && why.contains("not kept")
            {
                size /= 2;
            }
        }
        let next = s.w.dispatch.import_into(n_key.to_bytes());
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, n_key.verifying_key().to_bytes()),
            2,
            None,
        );
        let events = read_put_back_events(&mut reader, 4).await;
        assert_eq!(reader.cursor().generation, 2, "{events:?}");
        assert!(
            events.iter().any(
                |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
            if *k == key && *id == batch_id)
            ),
            "{events:?}"
        );
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_absence_ignores_a_hold_of_an_earlier_generation() {
    // Only a hold of the cursor's generation protects: once the Dispatch forgot a delete of
    // an earlier one, its absence is no rollback (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap();
    assert!(hold.protects);
    let generation = hold.observation.generation;
    let seq = hold.observation.seq + 10;
    reader.state.cursor.generation += 1;
    let later = crate::app::FeedPosition {
        generation: generation + 1,
        seq,
    };
    assert!(
        reader
            .put_back_absence_is_current(&key, later)
            .await
            .is_ok()
    );
    assert!(reader.alarm().is_none());
    // In its own generation the same hold makes the absence a rollback.
    reader.state.cursor.generation -= 1;
    let same = crate::app::FeedPosition { generation, seq };
    assert!(
        reader
            .put_back_absence_is_current(&key, same)
            .await
            .is_err()
    );
    assert!(reader.alarm().is_some());
}

#[tokio::test]
async fn test_record_put_back_key_change_drops_a_replacement_sent_past_the_window() {
    // Past the window in which the next generation's answer decides, a sent replacement
    // can't be settled by sending it again: it is dropped, of unknown outcome (Dispatch spec
    // 12.5 "Kept batches").
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        s.w.clock.advance_ms(31 * DAY_MS);
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .unacknowledged_events_for("sample")
                .await
                .unwrap()
                .iter()
                .any(
                    |e| matches!(e, AppEvent::PutBackRefused { key: k, batch_id: Some(id), .. }
                    if *k == key && *id == batch_id)
                )
        );
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
        assert_eq!(changed.applied().len(), applied);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_provider_loss_drops_a_sent_replacement_as_uncertain() {
    // After a loss the new sequence holds no batch of the lost one, so no answer can tell
    // whether the replacement applied: it is dropped, of unknown outcome, never sent again
    // (Dispatch spec 12.6).
    use super::moves::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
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
        reader.refresh_identity().await.unwrap();
        let _ = reader.receive(None).await;
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .unacknowledged_events_for("sample")
                .await
                .unwrap()
                .iter()
                .any(|e| matches!(e, AppEvent::PutBackRefused { key: k, reason, batch_id: Some(id), .. }
                    if *k == key && reason == "provider_loss" && *id == batch_id))
        );
        // The move its first send carried was of the lost sequence: nothing of it is sent.
        assert_eq!(reader.state.cursor.sent, 0);
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_key_change_in_place_ends_the_hold() {
    // The delete's generation ends: no later write of it can release the wait, so the
    // hold ends, its owner is told, and the cursor goes on past the delete (Dispatch spec
    // 10.3).
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_some());
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deleted);
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        // Ended in the switch-over's own commit: a follow without a read leaves no hold.
        reader.refresh_identity().await.unwrap();
        reader.follow_provider().await.unwrap();
        assert_eq!(reader.cursor().generation, 2);
        assert!(replacement_at(&reader, &key).is_none());
        read_put_back_events(&mut reader, 4).await;
        assert!(ended_by_generation(
            &reader.unacknowledged_events_for("sample").await.unwrap(),
            &key
        ));
        assert!(replacement_at(&reader, &key).is_none());
        assert!(
            reader
                .reader()
                .scan_raw(super::super::put_back::PREFIX)
                .await
                .unwrap()
                .is_empty()
        );
        // Told once, as a duty kept until acknowledged.
        assert_eq!(
            ended_by_generation_count(
                &reader.unacknowledged_events_for("sample").await.unwrap(),
                &key
            ),
            1
        );
        reader.flush_cursor().await.unwrap();
        assert!(changed.app(&reader.app_id()).cursor >= deleted);
        // Nothing the earlier generation's hold signed is written at the next.
        assert_eq!(changed.applied().len(), applied);
        // The owner goes on under the new generation: it writes the record back itself.
        // Every cursor passed the delete, so the Dispatch forgot it (Dispatch spec 10.3).
        let written = put_over_a_forgotten_delete(&mut reader, &target, &value(&["trusted"])).await;
        assert_eq!(written.version.generation, 2);
        assert_eq!(changed.applied().len(), applied + 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_limit_ignores_a_hold_of_an_earlier_generation() {
    // A hold bounds cursor moves only in its own generation: a position of another
    // generation is never capped by its `seq` (Dispatch spec 10.3).
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let hold = replacement_at(&reader, &key).unwrap();
    assert!(hold.protects);
    let seq = hold.observation.seq;
    assert_eq!(reader.put_back_limit(None), seq - 1);
    reader.state.cursor.generation += 1;
    assert_eq!(reader.put_back_limit(None), u64::MAX);
}

#[tokio::test]
async fn test_record_put_back_key_change_in_place_resends_an_unanswered_replacement_unchanged() {
    // A replacement sent at the earlier generation, its answer lost, stays kept and goes
    // again unchanged; the next generation's answer decides it, and it is never signed
    // again for that generation (Dispatch spec 10.3, 12.5 "Kept batches").
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        s.protocol
            .hold_deletes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let count = s.w.dispatch.applied().len();
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        read_on(&mut reader).await;
        assert_eq!(s.w.dispatch.applied().len(), count);
        let pending = replacement_at(&reader, &key)
            .and_then(|hold| hold.pending.clone())
            .unwrap();
        assert!(pending.kept_ms.is_some());
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        let batch_id = batch.id().unwrap();
        let changed = change_the_key_in_place(&s);
        let applied = changed.applied().len();
        let events = read_put_back_events(&mut reader, 4).await;
        assert_eq!(reader.cursor().generation, 2, "{events:?}");
        assert!(ended_by_generation(&events, &key), "{events:?}");
        assert!(replacement_at(&reader, &key).is_none());
        reader.flush_cursor().await.unwrap();
        // Sent again unchanged, the next generation never applied it: refused for good.
        let status = reader.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Refused { code },
                    ..
                }) if code == "stale_generation"
            ),
            "{status:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, AppEvent::KeptBatchSignedAgain { .. }))
        );
        assert_eq!(changed.applied().len(), applied);
        assert!(changed.app(&reader.app_id()).cursor >= deleted);
        // Refused, it never moved the cursor: nothing of its move is counted as sent, so a
        // service cursor moved past the app's by another instance is still told ahead.
        assert_eq!(reader.state.cursor.sent, 0);
        let me = reader.app_id();
        let position = reader.cursor().seq.max(changed.app(&me).cursor);
        for n in 0..3 {
            super::moves::note_at(&s.w, &changed, me, &format!("later {n}"));
        }
        changed.move_cursor(me, position + 2).unwrap();
        let events = read_put_back_events(&mut reader, 2).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::HeldCursorAhead { held, .. }
                if *held == position + 2)),
            "{events:?}"
        );
    })
    .await;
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

#[tokio::test]
async fn test_record_put_back_renewal_without_write_scope_releases() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let renewed = remove_put_back_scope(&s, &reader);
    let report = reader.receive(None).await.unwrap();
    assert_eq!(reader.cert().hash(), renewed.hash());
    assert!(report.events.iter().any(|e| matches!(e, AppEvent::PutBackRefused{key:k,reason,..} if *k==key && reason=="permission_missing")));
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_certificate_adoption_failed_reduction_keeps_put_back() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    let earlier = reader.cert().clone();
    let renewed = remove_put_back_scope(&s, &reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    reader.env.store = StoreHandle::inline(store.clone());
    store.fail_put_once(crate::app::state::key::PENDING_RECORD.as_bytes());

    assert!(matches!(
        reader.receive(None).await,
        Err(AppError::Store(crate::error::StoreError::Unavailable))
    ));
    assert_eq!(reader.cert(), &earlier);
    assert!(reader.state.put_backs.contains_key(&id));
    assert!(
        !reader
            .take_events()
            .iter()
            .any(|e| matches!(e, AppEvent::PutBackRefused { .. }))
    );
    assert_eq!(
        reader.state.next_duty,
        App::next_duty(&reader.reader()).await.unwrap()
    );
    let report = reader.receive(None).await.unwrap();
    assert_eq!(reader.cert(), &renewed);
    assert!(!reader.state.put_backs.contains_key(&id));
    assert_eq!(
        report
            .events
            .iter()
            .filter(|e| matches!(e, AppEvent::PutBackRefused { key: k, .. } if *k == key))
            .count(),
        1
    );
}

#[tokio::test]
async fn test_backup_carries_record_replacement_notices_with_every_duty() {
    use crate::app::events::{CertificateRefusal, Duty};
    use crate::app::state::key;

    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    read_on(&mut reader).await;
    let record_key = reader.record_key(&target).unwrap();
    let mut tx = reader.tx().unwrap();
    reader
        .keep_duty(
            &mut tx,
            Duty::CertificateRefused {
                issued_at: 1,
                refusal: CertificateRefusal::Protocol {
                    protocol: "sample".into(),
                    reason: "PutBackWaits or PutBackRefused".into(),
                },
            },
        )
        .unwrap();
    reader.commit(tx).await.unwrap();
    for backup in [
        reader.backup().await.unwrap(),
        reader.backup_layered().await.unwrap(),
    ] {
        assert!(backup.duties.iter().any(
            |notice| matches!(notice.duty, Duty::PutBackWaits { key, .. } if key == record_key)
        ));
        assert!(
            backup
                .duties
                .iter()
                .any(|notice| matches!(notice.duty, Duty::CertificateRefused { .. }))
        );
    }

    let damaged_id = reader.state.next_duty;
    let mut tx = reader.tx().unwrap();
    tx.put(
        &key::duty(damaged_id),
        &json!({"to": ["sample"], "duty": {"PutBackRefused": {}}}),
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    // One that doesn't read is counted, whatever its kind seems to be.
    for backup in [
        reader.backup().await.unwrap(),
        reader.backup_layered().await.unwrap(),
    ] {
        assert_eq!(backup.duties_left_behind, 1);
    }
}

#[tokio::test]
async fn test_record_put_back_older_backup_keeps_in_place_work_but_respects_release() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    let before = reader.backup().await.unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let held = reader.backup().await.unwrap();
    let mut restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &before,
    ))
    .await
    .unwrap();
    assert!(replacement_at(&restored, &key).is_some());
    let observation = replacement_at(&restored, &key).unwrap().observation.clone();
    let id = observation.id();
    let delete = observation.delete;
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    assert!(
        restored
            .release_put_back(&key, delete.version, &delete.item_hash)
            .await
            .is_err()
    );
    s.protocol
        .hold_deletes
        .store(false, std::sync::atomic::Ordering::SeqCst);
    s.protocol
        .observe_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    restored
        .release_put_back(&key, delete.version, &delete.item_hash)
        .await
        .unwrap();
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    ack_all(&mut restored).await;
    let mut restored = Box::pin(App::restore(
        s.env(),
        s.protocol.clone(),
        World::config(),
        &held,
    ))
    .await
    .unwrap();
    assert!(replacement_at(&restored, &key).is_none());
    assert!(restored.state.deletion_receipts.contains_key(&id));
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&duties, &key), 0, "{duties:?}");
    assert_eq!(s.w.dispatch.record_writes_sent(), sent);
}

async fn assert_released_put_back_survives_a_fresh_layered_restore(explicit_release: bool) {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};
    use std::sync::atomic::Ordering::SeqCst;

    let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    }])
    .await;
    let hold = replacement_at(&reader, &key).unwrap();
    let delete = hold.observation.delete;
    let id = hold.observation.id();
    ack_all(&mut reader).await;
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    if explicit_release {
        reader
            .release_put_back(&key, delete.version, &delete.item_hash)
            .await
            .unwrap();
    } else {
        let hold = replacement_at(&reader, &key).unwrap().clone();
        reader.try_put_back(hold).await.unwrap();
    }
    assert!(replacement_at(&reader, &key).is_none());
    assert!(matches!(
        reader.kept_batch(batch_id).await.unwrap(),
        Some(KeptBatchStatus::Dropped {
            reason: KeptBatchDrop::Uncertain,
            ..
        })
    ));
    let backup = reader.backup_layered().await.unwrap();
    assert!(backup.cursor.seq < delete.version.version);
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    s.protocol.hold_deletes_without_value.store(true, SeqCst);
    s.protocol.observe_deletes.store(false, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    for _ in 0..4 {
        restored.receive_known(None).await.unwrap();
    }
    let events = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(
        (
            replacement_at(&restored, &key).is_some(),
            waits_count(&events, &key)
        ),
        (false, 0),
        "{events:?}"
    );
    assert!(restored.state.deletion_receipts.contains_key(&id));
    assert!(restored.cursor().seq >= delete.version.version);
    assert_eq!(s.w.dispatch.record_writes_sent(), sent);
}

#[tokio::test]
async fn test_record_put_back_explicit_release_survives_a_fresh_layered_restore() {
    assert_released_put_back_survives_a_fresh_layered_restore(true).await;
}

#[tokio::test]
async fn test_record_put_back_later_observe_survives_a_fresh_layered_restore() {
    assert_released_put_back_survives_a_fresh_layered_restore(false).await;
}

#[tokio::test]
async fn test_record_put_back_first_observe_writes_no_release_tombstone() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    let (_writer, mut reader, _, _) = delete_for_put_back(&s).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    read_on(&mut reader).await;
    assert!(reader.state.put_backs.is_empty());
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::RELEASED_PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
}

#[derive(Clone, Copy)]
enum OlderRelease {
    Sent,
    Prepared,
    SignedUnsent,
}

async fn assert_released_put_back_survives_an_older_in_place_restore(
    setup: OlderRelease,
    explicit_release: bool,
) {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};
    use std::sync::atomic::Ordering::SeqCst;

    let (s, reader, target, key, batch_id) = match setup {
        OlderRelease::Prepared => {
            let s = Setup::new();
            let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            read_on(&mut reader).await;
            (s, reader, target, key, None)
        }
        OlderRelease::Sent | OlderRelease::SignedUnsent => {
            let (s, reader, target, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            }])
            .await;
            (s, reader, target, key, Some(batch_id))
        }
    };
    let mut reader = reader;
    let mut hold = replacement_at(&reader, &key).unwrap().clone();
    if matches!(setup, OlderRelease::SignedUnsent) {
        hold.pending.as_mut().unwrap().kept_ms = None;
        hold.cursor_generation = None;
        let mut tx = reader.tx().unwrap();
        reader.keep_put_back(hold.clone(), &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
    }
    let observation = hold.observation.clone();
    let id = observation.id();
    ack_all(&mut reader).await;
    reader
        .protocol_commit(
            "sample",
            &[LocalWrite::Put {
                key: b"unrelated".to_vec(),
                value: b"preserved".to_vec(),
            }],
        )
        .await
        .unwrap();
    let older = reader.backup_layered().await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    if explicit_release {
        reader
            .release_put_back(
                &key,
                observation.delete.version,
                &observation.delete.item_hash,
            )
            .await
            .unwrap();
    } else {
        match setup {
            OlderRelease::Sent => reader.try_put_back(hold).await.unwrap(),
            OlderRelease::Prepared => {
                reader.state.put_backs.get_mut(&id).unwrap().protects = false;
                reader.state.cursor.seq = observation.seq.saturating_sub(1);
                let mut tx = reader.tx().unwrap();
                reader
                    .saw_put_back_write(
                        &key,
                        Some(&id),
                        observation.revision(),
                        None,
                        Some((s.w.clock.now_ms(), observation.written_at_ms)),
                        &mut tx,
                    )
                    .await
                    .unwrap();
                reader.commit(tx).await.unwrap();
            }
            OlderRelease::SignedUnsent => {
                hold.observing = true;
                let mut tx = reader.tx().unwrap();
                reader.keep_put_back(hold, &mut tx).unwrap();
                reader.commit(tx).await.unwrap();
                reader
                    .retry_deletions(&reader.begin_budget())
                    .await
                    .unwrap();
            }
        }
    }
    assert!(replacement_at(&reader, &key).is_none());
    assert!(reader.state.deletion_receipts.contains_key(&id));
    if let Some(batch_id) = batch_id
        && matches!(setup, OlderRelease::Sent)
    {
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(KeptBatchStatus::Dropped {
                reason: KeptBatchDrop::Uncertain,
                ..
            })
        ));
    }

    let mut writer = s.join("desktop").await;
    writer.read_record(&target).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(!reader.state.deletion_receipts.contains_key(&id));
    assert!(reader.cursor().seq < observation.seq);
    let delete_base = reader
        .held_record(&key)
        .await
        .unwrap()
        .unwrap()
        .delete_base()
        .unwrap();
    assert_ne!(delete_base, observation.delete);
    assert!(
        !reader
            .reader()
            .exists(&observation.store_key())
            .await
            .unwrap()
    );
    assert!(reader.kept_batches().await.unwrap().is_empty());

    ack_all(&mut reader).await;
    drop(reader);

    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let hold_recreated = replacement_at(&restored, &key).is_some();
    let release_preserved = restored.state.deletion_receipts.contains_key(&id);
    restored.read_record_fresh(&target).await.unwrap();
    let base_preserved = restored
        .held_record(&key)
        .await
        .unwrap()
        .unwrap()
        .delete_base()
        == Some(delete_base);
    let other_preserved = restored
        .protocol_get("sample", b"unrelated")
        .await
        .unwrap()
        .as_deref()
        == Some(b"preserved".as_slice());
    let outcome_preserved = match batch_id {
        Some(batch_id) if matches!(setup, OlderRelease::Sent) => matches!(
            restored.kept_batch(batch_id).await.unwrap(),
            Some(KeptBatchStatus::Dropped {
                reason: KeptBatchDrop::Uncertain,
                ..
            })
        ),
        _ => true,
    };

    writer
        .put_record(&target, &value(&["different"]), vec![])
        .await
        .unwrap();
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let posts = s.w.dispatch.record_writes_sent() - sent;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(
        (hold_recreated, waits_count(&duties, &key), posts),
        (false, 0, 0),
        "{events:?}"
    );
    assert!(release_preserved && base_preserved && other_preserved && outcome_preserved);
}

#[tokio::test]
async fn test_record_put_back_explicit_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Sent, true).await;
}

#[tokio::test]
async fn test_record_put_back_later_observe_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Sent, false).await;
}

#[tokio::test]
async fn test_record_put_back_feed_enriched_prepare_release_survives_an_older_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Prepared, false)
        .await;
}

#[tokio::test]
async fn test_record_put_back_retried_signed_unsent_release_survives_an_older_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::SignedUnsent, false)
        .await;
}

#[tokio::test]
async fn test_record_put_back_prepare_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::Prepared, true).await;
}

#[tokio::test]
async fn test_record_put_back_signed_unsent_release_survives_an_older_in_place_restore() {
    assert_released_put_back_survives_an_older_in_place_restore(OlderRelease::SignedUnsent, true)
        .await;
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_keeps_exact_local_receipt_position() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let receipt_key = observation.key_in(super::super::deletion::RECEIPTS);
    let raw = reader
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let mut exact: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    exact["d"]["seq"] = json!(observation.seq + 2);
    let mut tx = reader.tx().unwrap();
    tx.put_raw(&receipt_key, serde_json::to_vec(&exact).unwrap())
        .unwrap();
    reader.commit(tx).await.unwrap();
    drop(reader);

    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let raw = restored
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let restored_receipt: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let position_preserved = restored_receipt["d"]["seq"] == exact["d"]["seq"];
    writer
        .put_record(&target, &value(&["different"]), vec![])
        .await
        .unwrap();
    restored.read_record_fresh(&target).await.unwrap();
    let receipt_after_write = restored.state.deletion_receipts.contains_key(&id);
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    let posts = s.w.dispatch.record_writes_sent() - sent;
    assert_eq!(
        (
            position_preserved,
            receipt_after_write,
            replacement_at(&restored, &key).is_some(),
            waits_count(&duties, &key),
            posts,
        ),
        (true, true, false, 0, 0),
        "{events:?}"
    );
}

#[tokio::test]
async fn test_record_put_back_hold_free_in_place_restore_preserves_the_tombstone() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    let (mut writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let newer = reader.backup_layered().await.unwrap();
    assert!(newer.put_backs.is_empty());
    drop(reader);
    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &newer)
        .await
        .unwrap();
    let tombstone_key = observation.key_in(super::super::put_back::RELEASED_PREFIX);
    let survived_hold_free = restored.reader().exists(&tombstone_key).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    restored.read_record_fresh(&target).await.unwrap();
    assert!(!restored.state.deletion_receipts.contains_key(&id));
    drop(restored);

    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let survived_older = restored.reader().exists(&tombstone_key).await.unwrap();
    let hold_recreated = replacement_at(&restored, &key).is_some();
    s.protocol.observe_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    restored.refresh_identity().await.unwrap();
    let events = read_put_back_events(&mut restored, 4).await;
    let duties = restored.unacknowledged_events_for("sample").await.unwrap();
    let posts = s.w.dispatch.record_writes_sent() - sent;
    assert_eq!(
        (
            survived_hold_free,
            survived_older,
            hold_recreated,
            waits_count(&duties, &key),
            posts,
        ),
        (true, true, false, 0, 0),
        "{events:?}"
    );
    let fresh = App::restore(
        s.env_on(Arc::new(MemoryStore::new())),
        s.protocol.clone(),
        World::config(),
        &older,
    )
    .await
    .unwrap();
    assert!(!fresh.reader().exists(&tombstone_key).await.unwrap());
}

#[tokio::test]
async fn test_record_put_back_local_release_does_not_count_as_left_behind() {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let key = observation.key;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    assert!(
        reader
            .state
            .deletion_receipts
            .contains_key(&observation.id())
    );
    older.own_doc = removed.signed().clone();
    for layer in &mut older.layers {
        layer.deletions.clear();
    }
    ack_all(&mut reader).await;
    drop(reader);
    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let events = restored.take_events();
    assert!(!events.iter().any(|event| matches!(
        event,
        AppEvent::RestoreLeftBehind { owed_calls, .. } if *owed_calls > 0
    )));
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_refuses_invalid_local_receipts() {
    use std::sync::atomic::Ordering::SeqCst;

    for (field, invalid) in [("seq", json!(0)), ("read_scope", json!("not a scope"))] {
        let s = Setup::new();
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        ack_all(&mut reader).await;
        let older = reader.backup_layered().await.unwrap();
        let observation = replacement_at(&reader, &key).unwrap().observation.clone();
        s.protocol.hold_deletes.store(false, SeqCst);
        s.protocol.observe_deletes.store(true, SeqCst);
        reader
            .release_put_back(
                &key,
                observation.delete.version,
                &observation.delete.item_hash,
            )
            .await
            .unwrap();
        let receipt_key = observation.key_in(super::super::deletion::RECEIPTS);
        let raw = reader
            .reader()
            .get_raw(receipt_key.as_bytes())
            .await
            .unwrap()
            .unwrap();
        let mut malformed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        malformed["d"][field] = invalid.clone();
        let mut tx = reader.tx().unwrap();
        tx.put_raw(&receipt_key, serde_json::to_vec(&malformed).unwrap())
            .unwrap();
        reader.commit(tx).await.unwrap();
        drop(reader);
        assert!(
            App::restore(s.env(), s.protocol.clone(), World::config(), &older)
                .await
                .is_err(),
            "accepted {field}={invalid}"
        );
    }
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_does_not_count_as_left_behind() {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let id = observation.id();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &id.0,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let removed = remove_app(&s, writer.app_id());
    reader.refresh_identity().await.unwrap();
    older.own_doc = removed.signed().clone();
    for layer in &mut older.layers {
        layer.deletions.clear();
    }
    let mut tx = reader.tx().unwrap();
    reader
        .retire_deletion_receipts(id.0, None, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.deletion_receipts.contains_key(&id));
    ack_all(&mut reader).await;
    drop(reader);
    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    let events = restored.take_events();
    assert!(!events.iter().any(|event| matches!(
        event,
        AppEvent::RestoreLeftBehind { owed_calls, .. } if *owed_calls > 0
    )));
    assert!(restored.state.deletion_receipts.contains_key(&id));
}

async fn restore_tombstone_only_hold(
    contradictory: bool,
    carried_position: bool,
) -> (Setup, App, super::super::deletion::Id, Option<(u64, u64)>) {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, writer, mut reader, mut older) = Box::pin(scoped_deletion_backup(true)).await;
    let observation = older.put_backs[0].observation.clone();
    let id = observation.id();
    if contradictory {
        older.deletions.push(observation.clone());
    }
    let position = if carried_position {
        let mut position = None;
        for layer in &mut older.layers {
            for receipt in &mut layer.deletions {
                let mut raw = serde_json::to_value(&*receipt).unwrap();
                let generation = raw["generation"].as_u64().unwrap() + 1;
                let seq = raw["seq"].as_u64().unwrap() + 2;
                raw["generation"] = json!(generation);
                raw["seq"] = json!(seq);
                position = Some((generation, seq));
                *receipt = serde_json::from_value(raw).unwrap();
            }
        }
        position
    } else {
        for layer in &mut older.layers {
            layer.deletions.clear();
        }
        None
    };
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &id.0,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    if !contradictory {
        let removed = remove_app(&s, writer.app_id());
        reader.refresh_identity().await.unwrap();
        older.own_doc = removed.signed().clone();
    }
    let mut tx = reader.tx().unwrap();
    reader
        .retire_deletion_receipts(id.0, None, &mut tx)
        .unwrap();
    reader.commit(tx).await.unwrap();
    assert!(!reader.state.deletion_receipts.contains_key(&id));
    drop(reader);
    let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    (s, restored, id, position)
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_filters_contradictory_deletion() {
    let (_s, restored, id, _) = restore_tombstone_only_hold(true, false).await;
    assert!(!restored.state.deletions.contains_key(&id));
    assert!(!restored.state.put_backs.contains_key(&id));
    assert!(restored.state.deletion_receipts.contains_key(&id));
}

#[tokio::test]
async fn test_record_put_back_tombstone_only_release_preserves_carried_receipt_position() {
    let (_s, restored, id, position) = restore_tombstone_only_hold(false, true).await;
    let position = position.unwrap();
    let receipt = serde_json::to_value(restored.state.deletion_receipts.get(&id).unwrap()).unwrap();
    assert_eq!(
        (
            receipt["generation"].as_u64().unwrap(),
            receipt["seq"].as_u64().unwrap()
        ),
        position
    );
}

#[tokio::test]
async fn test_record_put_back_leave_deletes_only_its_own_release_tombstones() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    let (writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let tombstone_key = observation.key_in(super::super::put_back::RELEASED_PREFIX);
    assert!(reader.reader().exists(&tombstone_key).await.unwrap());
    let other = writer.app_id();
    assert_eq!(
        reader
            .leave(crate::app::LeaveMode::Immediate(
                crate::app::UserConfirmed::new()
            ))
            .await
            .unwrap(),
        crate::app::LeaveReport::Done
    );
    assert!(
        reader
            .reader()
            .scan_raw(super::super::put_back::RELEASED_PREFIX)
            .await
            .unwrap()
            .is_empty()
    );
    drop(writer);
    App::load(s.env(), s.protocol.clone(), World::config(), other)
        .await
        .unwrap();
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_requires_durable_release_evidence() {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, mut reader, target, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    }])
    .await;
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    let id = observation.id();
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    let mut writer = s.join("desktop").await;
    writer.read_record(&target).await.unwrap();
    writer.delete_record(&target, vec![]).await.unwrap();
    reader.read_record_fresh(&target).await.unwrap();
    assert!(!reader.state.deletion_receipts.contains_key(&id));
    let mut tx = reader.tx().unwrap();
    tx.delete(&format!("kb/{}", pubky_dispatch_core::enc::b64(&batch_id)))
        .unwrap();
    tx.delete(&observation.key_in(super::super::put_back::RELEASED_PREFIX))
        .unwrap();
    reader.commit(tx).await.unwrap();
    drop(reader);

    let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    assert!(replacement_at(&restored, &key).is_some());
    assert!(!restored.state.deletion_receipts.contains_key(&id));
    assert!(
        !restored
            .reader()
            .exists(&observation.key_in(super::super::put_back::RELEASED_PREFIX))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_uses_exact_receipt_reads() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    let delete = replacement_at(&reader, &key).unwrap().observation.delete;
    reader
        .release_put_back(&key, delete.version, &delete.item_hash)
        .await
        .unwrap();
    let empty = reader.backup_layered().await.unwrap();
    assert!(empty.put_backs.is_empty());
    drop(reader);
    let store = Arc::new(FaultStore::new(s.w.store.clone(), StoreFault::None));
    store.fail_scan(b"delack/", 0);
    for backup in [&older, &empty] {
        let mut env = s.env();
        env.store = StoreHandle::inline(store.clone());
        App::restore(env, s.protocol.clone(), World::config(), backup)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn test_record_put_back_in_place_restore_coalesces_only_identical_receipts() {
    use std::sync::atomic::Ordering::SeqCst;

    let s = Setup::new();
    s.protocol.prepare_with_receipt.store(true, SeqCst);
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: "ops".into(),
        after: 0,
    });
    let _ = reader.receive(None).await;
    assert!(reader.state.deletion_receipts.len() == 1);
    let observation = replacement_at(&reader, &key).unwrap().observation.clone();
    ack_all(&mut reader).await;
    let older = reader.backup_layered().await.unwrap();
    s.w.clock.advance_ms(1);
    let another = reader.backup_layered().await.unwrap();
    s.protocol.publish_records.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    reader
        .release_put_back(
            &key,
            observation.delete.version,
            &observation.delete.item_hash,
        )
        .await
        .unwrap();
    drop(reader);
    let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
        .await
        .unwrap();
    assert_eq!(restored.state.deletion_receipts.len(), 1);
    let receipt_key = restored
        .state
        .deletion_receipts
        .values()
        .next()
        .unwrap()
        .store_key();
    let raw = restored
        .reader()
        .get_raw(receipt_key.as_bytes())
        .await
        .unwrap()
        .unwrap();
    let mut conflicting: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    conflicting["d"]["owner"] = json!("other");
    let mut tx = restored.tx().unwrap();
    tx.put_raw(&receipt_key, serde_json::to_vec(&conflicting).unwrap())
        .unwrap();
    restored.commit(tx).await.unwrap();
    drop(restored);
    assert!(
        App::restore(s.env(), s.protocol.clone(), World::config(), &another)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn test_record_put_back_leave_releases_the_protocol_with_its_notice() {
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    reader.leave(crate::app::LeaveMode::TwoStep).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    assert!(reader.take_events().iter().any(
        |e| matches!(e,AppEvent::PutBackRefused{key:k, reason,..} if *k==key && reason=="left")
    ));
}

#[tokio::test]
async fn test_record_publication_checks_a_second_delete_while_the_first_waits() {
    let s = Setup::new();
    let (mut writer, mut reader, target, first) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    *s.protocol.pending_publication.lock().unwrap() = Some(
        replacement_at(&reader, &key)
            .unwrap()
            .observation
            .delete
            .version,
    );
    let updated = value(&["trusted", "next"]);
    writer.put_record(&target, &updated, vec![]).await.unwrap();
    read_on(&mut reader).await;
    let second = writer.delete_record(&target, vec![]).await.unwrap().version;
    read_on(&mut reader).await;
    assert_eq!(reader.state.put_backs.len(), 2);
    writer.put_record(&target, &updated, vec![]).await.unwrap();
    read_on(&mut reader).await;
    read_on(&mut reader).await;
    assert_eq!(reader.state.put_backs.len(), 1);
    assert_eq!(
        replacement_at(&reader, &key).unwrap().observation.seq,
        first
    );
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&reader.app_id()).cursor < first);
    *s.protocol.pending_publication.lock().unwrap() = None;
    read_on(&mut reader).await;
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&reader.app_id()).cursor >= second.version);
}

#[tokio::test]
async fn test_record_publication_keeps_the_cursor_until_a_read_covers_an_upload() {
    for retry_first in [false, true] {
        Box::pin(async {
            let s = Setup::new();
            let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            let id = reader.app_id();
            read_on(&mut reader).await;
            *s.protocol.pending_publication.lock().unwrap() = Some(
                replacement_at(&reader, &key)
                    .unwrap()
                    .observation
                    .delete
                    .version,
            );
            let following = writer
                .put_record(&target, &value(&["trusted", "next"]), vec![])
                .await
                .unwrap();
            read_on(&mut reader).await;
            s.w.dispatch
                .make_divergent(writer.app_id(), key, [2; 32])
                .unwrap();
            let uploaded = s.w.dispatch.seq();
            assert!(following.version.version < uploaded);
            // Neither the publication retry nor the scheduled key read can reach the service yet.
            for _ in 0..8 {
                s.w.dispatch.fail_next(Fault::Unreachable {
                    path: "/records/".into(),
                    after: 0,
                });
            }
            read_on(&mut reader).await;
            assert_eq!(
                reader.record_upload(&key).await.unwrap().unwrap().seq,
                uploaded
            );
            assert!(s.w.dispatch.app(&id).cursor < deleted);
            drop(reader);
            let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
                .await
                .unwrap();
            // Enter through the public app to load its saved protocol positions before a retry.
            reader.flush_cursor().await.unwrap();
            assert!(s.w.dispatch.app(&id).cursor < deleted);
            *s.protocol.pending_publication.lock().unwrap() = None;
            s.w.dispatch.lock().faults.clear();
            let divergent = s.w.dispatch.lock().shared.divergent.remove(&key).unwrap();
            let earlier = || {
                s.w.dispatch.fail_next(Fault::Head {
                    path: "/records/".into(),
                    at: Some(following.version.version),
                    forked: false,
                })
            };
            // Both paths read the same signed application as it stood just before the upload.
            earlier();
            let hold = replacement_at(&reader, &key).unwrap().clone();
            let reads = s.w.dispatch.lock().shared.record_reads.len();
            reader.try_put_back(hold).await.unwrap();
            assert_eq!(&s.w.dispatch.lock().shared.record_reads[reads..], &[key]);
            assert!(replacement_at(&reader, &key).is_some());
            earlier();
            assert!(matches!(
                reader.read_record_fresh(&target).await.unwrap(),
                RecordRead::Kept { record: Some(held), reason: KeptReason::Inconclusive }
                    if held.version == following.version && held.content == following.content
            ));
            assert!(replacement_at(&reader, &key).is_some());
            let now = std::mem::replace(&mut s.w.dispatch.lock().seq, following.version.version);
            s.w.dispatch.fail_next(Fault::Head {
                path: "records?collection".into(),
                at: Some(following.version.version),
                forked: false,
            });
            assert_eq!(
                reader
                    .list_collection(&target.collection)
                    .await
                    .unwrap()
                    .records,
                1
            );
            s.w.dispatch.lock().seq = now;
            assert!(replacement_at(&reader, &key).is_some());
            assert!(s.w.dispatch.lock().faults.is_empty());
            assert_eq!(
                reader.record_upload(&key).await.unwrap().unwrap().seq,
                uploaded
            );
            reader.flush_cursor().await.unwrap();
            assert!(s.w.dispatch.app(&id).cursor < deleted);

            s.w.dispatch.lock().shared.divergent.insert(key, divergent);
            if retry_first {
                let hold = replacement_at(&reader, &key).unwrap().clone();
                reader.try_put_back(hold).await.unwrap();
                assert!(replacement_at(&reader, &key).is_none());
            }
            let current = reader.read_record_fresh(&target).await.unwrap();
            let RecordRead::Fresh(record) = current else {
                panic!("covering read after retry {retry_first}: {current:?}");
            };
            assert_eq!(record.version, following.version);
            assert!(record.divergent, "covering read after retry {retry_first}");
            assert!(replacement_at(&reader, &key).is_none());
            read_on(&mut reader).await;
            assert!(reader.record_upload(&key).await.unwrap().is_none());
            assert!(s.w.dispatch.app(&id).cursor >= uploaded);
        })
        .await;
    }
}

#[tokio::test]
async fn test_record_publication_protection_covers_the_interval_before_a_later_read() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let generation = replacement_at(&reader, &key)
            .unwrap()
            .observation
            .generation;
        writer
            .put_record(&s.target("other"), &value(&["new"]), vec![])
            .await
            .unwrap();
        reader.read_record(&target).await.unwrap();
        let latest = reader
            .record_view(&key, &target.collection)
            .await
            .unwrap()
            .unwrap()
            .at;
        assert!(matches!(latest, crate::app::records::CurrentAt::Answer(v) if v.version > deleted));

        let at = |seq| crate::app::records::CurrentAt::Answer(RecordVersion::new(generation, seq));
        let answer = crate::app::records::MissingFrom::Key;
        let mut tx = reader.tx().unwrap();
        assert!(
            !reader
                .note_absent(&key, at(deleted - 1), answer, &mut tx)
                .await
                .unwrap()
        );
        assert!(replacement_at(&reader, &key).is_some());
        let outcome = reader.note_absent(&key, at(deleted), answer, &mut tx).await;
        assert!(matches!(
            outcome,
            Err(AppError::Alarm(Alarm::Rollback { .. }))
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_waits_for_the_owner_before_changing_divergence() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, _, _) = unread_deletion(&s, &value(&["first"])).await;
        let key = reader.record_key(&target).unwrap();
        s.protocol
            .observation_unavailable
            .store(true, std::sync::atomic::Ordering::SeqCst);
        read_on(&mut reader).await;
        let mut tx = reader.tx().unwrap();
        reader
            .note_view_divergence(&key, true, &mut tx)
            .await
            .unwrap();
        reader.commit(tx).await.unwrap();
        writer
            .put_record(&target, &value(&["first", "next"]), vec![])
            .await
            .unwrap();

        let id = reader.app_id();
        drop(reader);
        let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        let waiting = reader.read_record_fresh(&target).await.unwrap();
        assert!(matches!(
            waiting,
            RecordRead::Kept {
                reason: KeptReason::Inconclusive,
                ..
            }
        ));
        assert!(reader.is_divergent(&key).await.unwrap());
        s.protocol
            .observation_unavailable
            .store(false, std::sync::atomic::Ordering::SeqCst);
        read_on(&mut reader).await;
        assert!(matches!(
            reader.read_record_fresh(&target).await.unwrap(),
            RecordRead::Fresh(_)
        ));
        assert!(!reader.is_divergent(&key).await.unwrap());
    })
    .await;
}

/// Collection pages list only live records. A held deletion stays available by key
/// through a completed listing and a restart, until a later publication covers it.
#[tokio::test]
async fn test_record_publication_listing_preserves_the_deletion_returned_by_key() {
    let s = Setup::new();
    let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    let id = reader.app_id();
    read_on(&mut reader).await;
    let page = reader.list_collection(&target.collection).await.unwrap();
    assert_eq!(page.records, 0);
    assert!(!page.more);
    drop(reader);

    let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let read = reader.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(&read, RecordRead::Fresh(record) if record.content == RecordContent::Deleted
        && record.version.version == deleted),
        "{read:?}"
    );
    assert_eq!(
        replacement_at(&reader, &key).unwrap().observation.seq,
        deleted
    );
    reader.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor < deleted);
    writer
        .put_record(&target, &value(&["trusted", "next"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_none());
    assert!(s.w.dispatch.app(&id).cursor >= deleted);
}

/// A new service cursor changes a kept request even when every signed operation is
/// unchanged. After reload only the request that already reached the service may go late.
#[tokio::test]
async fn test_record_publication_kept_batch_rechecks_its_cursor_after_reload() {
    use crate::app::KeptBatchStatus;
    use std::sync::atomic::Ordering::SeqCst;

    for covered in [false, true] {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut app = s.join("phone").await;
        let app_id = app.app_id();
        let target = s.target("protected");
        read_on(&mut app).await;
        writer
            .put_record(&target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
        app.receive(None).await.unwrap();
        let cursor = app.cursor().seq;
        assert!(app.service_cursor().seq < cursor);
        let before = s.w.clock.now_ms() + 600_000;
        let unavailable = || {
            s.w.dispatch.fail_next(Fault::Error {
                path: "ops".into(),
                code: ErrorCode::Unavailable,
                current: json!(null),
            })
        };
        unavailable();
        let id = app
            .submit_batch(super::moves::kept_peer_batch(s.w.bob.public()).first_send_before(before))
            .await
            .unwrap_err()
            .kept_batch()
            .unwrap();

        s.protocol.hold_deletes.store(true, SeqCst);
        let deleted = writer
            .delete_record(&target, vec![])
            .await
            .unwrap()
            .version
            .version;
        unavailable();
        app.receive(None).await.unwrap();
        let key = app.record_key(&target).unwrap();
        assert_eq!(replacement_at(&app, &key).unwrap().observation.seq, deleted);
        assert!(cursor < deleted);
        if covered {
            writer
                .put_record(&target, &value(&["trusted", "next"]), vec![])
                .await
                .unwrap();
            unavailable();
            app.receive(None).await.unwrap();
            assert!(replacement_at(&app, &key).is_none());
            app.flush_cursor().await.unwrap();
            assert!(app.service_cursor().seq > cursor);
        }
        drop(app);
        let mut app = App::load(s.env(), s.protocol.clone(), World::config(), app_id)
            .await
            .unwrap();
        s.w.clock.set_ms(before);
        let start = s.router.log().len();
        if covered {
            assert!(app.resume_batches().await.is_err());
            assert!(matches!(
                app.kept_batch(id).await.unwrap(),
                Some(KeptBatchStatus::Kept { .. })
            ));
        } else {
            app.resume_batches().await.unwrap();
            assert!(matches!(
                app.kept_batch(id).await.unwrap(),
                Some(KeptBatchStatus::Applied { .. })
            ));
        }
        let posts = s.router.log()[start..]
            .iter()
            .filter(|request| request.starts_with("POST ") && request.ends_with("/ops"))
            .count();
        assert_eq!(posts, usize::from(!covered));
    }
}

#[tokio::test]
async fn test_record_publication_shared_store_handoff_keeps_the_real_service_cursor() {
    let s = Setup::new();
    let (mut writer, reader, target, _) = delete_for_put_back(&s).await;
    let id = reader.app_id();
    drop(reader);
    let host = StoreHandle::inline(Arc::clone(&s.w.store) as Arc<dyn StateStore>);
    let owner = host.acquire("host/phone/session").await.unwrap();
    let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    read_on(&mut reader).await;
    let key = reader.record_key(&target).unwrap();
    let delete = replacement_at(&reader, &key).unwrap().observation.delete;
    assert!(matches!(
        host.acquire("host/phone/session").await,
        Err(crate::error::StoreError::InUse)
    ));
    reader.flush_cursor().await.unwrap();
    drop(reader);
    drop(owner);
    let _new_owner = host.acquire("host/phone/session").await.unwrap();
    let mut next = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    assert_eq!(
        replacement_at(&next, &key).unwrap().observation.delete,
        delete
    );
    read_on(&mut next).await;
    next.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor < delete.version.version);
    assert!(held_at_dispatch(&s, &key));
    writer
        .put_record(&target, &value(&["trusted", "next"]), vec![])
        .await
        .unwrap();
    read_on(&mut next).await;
    next.flush_cursor().await.unwrap();
    assert!(s.w.dispatch.app(&id).cursor >= delete.version.version);
}

#[tokio::test]
async fn test_record_publication_waits_for_the_qualified_successor_after_a_lifetime_ends() {
    use std::sync::atomic::Ordering::SeqCst;
    Box::pin(async {
        let s = Setup::new();
        s.protocol.qualify_items.store(true, SeqCst);
        s.protocol.observe_values.store(true, SeqCst);
        s.protocol.end_mark_at_delete.store(true, SeqCst);
        s.protocol.hold_deletes.store(true, SeqCst);
        let request = s.approve(&app_keys("wallet"), &ALL_PERMISSIONS);
        let mut writer = App::join(
            s.env(),
            Arc::new(ItemsProtocol::default()),
            World::config(),
            request,
        )
        .await
        .unwrap();
        let mut reader = s.join("phone").await;
        let target = s.target("n1");
        let key = reader.record_key(&target).unwrap();
        let first = value(&["n1", "first"]);
        writer.put_record(&target, &first, vec![]).await.unwrap();
        read_on(&mut reader).await;
        let deletion = writer.delete_record(&target, vec![]).await.unwrap().version;
        read_on(&mut reader).await;
        assert_eq!(reader.record_seen(&key).await.unwrap(), None);
        assert_eq!(
            reader.protocol_get("sample", &key).await.unwrap(),
            Some(lifetime_version(deletion))
        );
        assert!(replacement_at(&reader, &key).is_some());

        // Both earlier items are present, but this value names a different record.
        writer
            .put_record(&target, &value(&["n2", "n1", "first"]), vec![])
            .await
            .unwrap();
        reader.read_record_fresh(&target).await.unwrap();
        assert!(replacement_at(&reader, &key).is_some());
        assert_eq!(
            reader
                .protocol_get("sample", b"accepted-items")
                .await
                .unwrap(),
            Some(first)
        );
        reader.flush_cursor().await.unwrap();
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deletion.version);

        let complete = value(&["n1", "first", "n2"]);
        writer.put_record(&target, &complete, vec![]).await.unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(
            reader.record_seen(&key).await.unwrap(),
            Some(complete.clone())
        );
        assert_eq!(
            reader
                .protocol_get("sample", b"accepted-items")
                .await
                .unwrap(),
            Some(complete)
        );
        assert!(s.w.dispatch.app(&reader.app_id()).cursor >= deletion.version);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_retries_the_signed_merge_after_reopening() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let later = writer
            .put_record(&target, br#"{"items":["next"],"note":"keep"}"#, vec![])
            .await
            .unwrap();
        let base = Condition::RecordCurrent {
            key,
            revision: pubky_dispatch_core::shared::ApplicationRef {
                generation: later.version.generation,
                seq: later.version.version,
                item_hash: s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            },
            deleted: false,
        };
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let count = s.w.dispatch.applied().len();
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        read_on(&mut reader).await;
        assert_eq!(s.w.dispatch.applied().len(), count);
        assert!(s.w.dispatch.app(&reader.app_id()).cursor < deleted);
        let hold = replacement_at(&reader, &key).unwrap();
        let pending = hold.pending.as_ref().unwrap();
        assert!(pending.kept_ms.is_some());
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        assert_eq!(batch.ops()[0].body().conditions, vec![base]);
        let item = batch.ops()[0].item_hash().unwrap();
        let id = reader.app_id();
        drop(reader);
        let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        let current = writer.read_record_fresh(&target).await.unwrap();
        let RecordRead::Fresh(current) = current else {
            panic!("expected current record")
        };
        assert!(current.version > later.version);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(current.content.value().unwrap()).unwrap(),
            json!({"items":["next","trusted"],"note":"keep"})
        );
        assert_eq!(s.w.dispatch.applied().len(), count + 1);
        assert_eq!(
            s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            item
        );
        assert!(s.w.dispatch.app(&id).cursor >= deleted);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_lost_reply_keeps_one_signed_replacement() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        let base = Condition::RecordCurrent {
            key,
            revision: pubky_dispatch_core::shared::ApplicationRef {
                generation: reader.cursor().generation,
                seq: deleted,
                item_hash: s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            },
            deleted: true,
        };
        let count = s.w.dispatch.applied().len();
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        read_on(&mut reader).await;
        let pending = replacement_at(&reader, &key)
            .unwrap()
            .pending
            .as_ref()
            .unwrap();
        let batch = crate::client::Batch::from_body(pending.body.clone()).unwrap();
        assert_eq!(batch.ops()[0].body().conditions, vec![base]);
        assert_eq!(
            s.w.dispatch.applied().last().unwrap().item_hash().unwrap(),
            batch.ops()[0].item_hash().unwrap()
        );
        assert_eq!(s.w.dispatch.app(&reader.app_id()).cursor, deleted);
        let id = reader.app_id();
        drop(reader);
        let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        read_on(&mut reader).await;
        reader.flush_cursor().await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(s.w.dispatch.applied().len(), count + 1);
        assert_eq!(
            writer
                .read_record(&target)
                .await
                .unwrap()
                .unwrap()
                .content
                .value(),
            Some(value(&["trusted"]).as_slice())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_restores_an_original_result_after_a_complete_successor() {
    use crate::app::{KeptBatchDrop, KeptBatchStatus};
    for applied in [false, true] {
        Box::pin(async {
            let s = Setup::new();
            let (mut writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
            let key = reader.record_key(&target).unwrap();
            s.protocol
                .publish_records
                .store(true, std::sync::atomic::Ordering::SeqCst);
            s.w.dispatch.fail_next(if applied {
                Fault::LoseAnswer { path: "ops".into() }
            } else {
                Fault::Unanswered {
                    path: "ops".into(),
                    after: 0,
                }
            });
            read_on(&mut reader).await;
            let sent = replacement_at(&reader, &key)
                .unwrap()
                .pending
                .clone()
                .unwrap();
            let id = crate::client::Batch::from_body(sent.body.clone())
                .unwrap()
                .id()
                .unwrap();
            assert_eq!(
                s.w.dispatch.app(&reader.app_id()).cursor >= deleted,
                applied
            );
            let now = writer.read_record(&target).await.unwrap().unwrap();
            assert_eq!(now.content.value().is_some(), applied);
            writer
                .put_record(&target, &value(&["trusted", "other"]), vec![])
                .await
                .unwrap();
            let count = s.w.dispatch.applied().len();
            let current = reader.read_record_fresh(&target).await.unwrap();
            assert!(matches!(current, RecordRead::Fresh(_)));
            assert!(replacement_at(&reader, &key).is_none());
            let backup = reader.backup_layered().await.unwrap();
            drop(reader);
            let mut reader = App::restore(
                s.env_on(Arc::new(MemoryStore::new())),
                s.protocol.clone(),
                World::config(),
                &backup,
            )
            .await
            .unwrap();
            let batches = reader.kept_batches().await.unwrap();
            assert_eq!(batches.len(), 1);
            assert_eq!(batches[0].0, id);
            assert_eq!(batches[0].1.body, sent.body);
            assert_eq!(batches[0].1.kept_ms, sent.kept_ms);
            read_on(&mut reader).await;
            match reader.kept_batch(id).await.unwrap().unwrap() {
                KeptBatchStatus::Applied { .. } => assert!(applied),
                KeptBatchStatus::Dropped {
                    reason: KeptBatchDrop::Refused { .. },
                    ..
                } => assert!(!applied),
                other => panic!("unexpected original outcome {other:?}"),
            }
            // Only the restore's own key was applied since.
            assert_eq!(s.w.dispatch.applied().len(), count + 1);
        })
        .await;
    }
}

#[tokio::test]
async fn test_record_publication_commits_the_acknowledged_cursor_with_the_signed_replacement() {
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, deleted) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        assert!(reader.service_cursor().seq < deleted);
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let id = reader.app_id();
        let hold = replacement_at(&reader, &key).unwrap().clone();
        reader.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        let written = s.w.dispatch.applied().len();
        assert_eq!(s.w.dispatch.app(&id).cursor, deleted);
        // Reopen at the submission commit before a later feed page could advance it.
        drop(reader);
        let mut reopened = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert!(replacement_at(&reopened, &key).is_none());
        assert_eq!(reopened.service_cursor().seq, deleted);
        assert_eq!(reopened.cursor().seq, deleted);
        read_on(&mut reopened).await;
        assert_eq!(s.w.dispatch.applied().len(), written);
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_restoring_an_earlier_merge_keeps_only_its_original_result() {
    Box::pin(async {
        let s = Setup::new();
        let (mut writer, mut reader, first, _) = delete_for_put_back(&s).await;
        read_on(&mut reader).await;
        let first_key = reader.record_key(&first).unwrap();
        *s.protocol.pending_publication.lock().unwrap() = Some(
            replacement_at(&reader, &first_key)
                .unwrap()
                .observation
                .delete
                .version,
        );
        writer
            .put_record(&first, &value(&["trusted"]), vec![])
            .await
            .unwrap();
        read_on(&mut reader).await;
        let target = s.target("other watched record");
        let key = reader.record_key(&target).unwrap();
        writer
            .put_record(&target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
        read_on(&mut reader).await;
        reader.read_record(&target).await.unwrap().unwrap();
        let deleted = writer
            .delete_record(&target, vec![])
            .await
            .unwrap()
            .version
            .version;
        read_on(&mut reader).await;
        assert_eq!(reader.state.put_backs.len(), 2);
        let successor = writer
            .put_record(&target, &value(&["next"]), vec![])
            .await
            .unwrap();
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
        reader.receive(None).await.unwrap();
        let duty = replacement_at(&reader, &key).unwrap();
        let original_delete = duty.observation.delete;
        let original = duty.pending.clone().unwrap();
        let batch = crate::client::Batch::from_body(original.body.clone()).unwrap();
        let expected_seq = successor.version.version;
        assert!(matches!(
            batch.ops()[0].body().conditions.as_slice(),
            [Condition::RecordCurrent { deleted: false, revision, .. }]
                if revision.seq == expected_seq
        ));
        let backup = reader.backup_layered().await.unwrap();
        writer
            .put_record(&target, &value(&["next", "trusted"]), vec![])
            .await
            .unwrap();
        reader.read_record_fresh(&target).await.unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert!(reader.service_cursor().seq < deleted);
        assert_eq!(
            reader.kept_batches().await.unwrap()[0].1.body,
            original.body
        );
        drop(reader);
        let mut restored = Box::pin(App::restore(
            s.env(),
            s.protocol.clone(),
            World::config(),
            &backup,
        ))
        .await
        .unwrap();
        let queued = restored.kept_batches().await.unwrap();
        assert!(replacement_at(&restored, &key).is_none());
        assert!(replacement_at(&restored, &first_key).is_some());
        assert_eq!(queued.len(), 1);
        assert_eq!(Some(queued[0].0), batch.id());
        assert_eq!(queued[0].1.body, original.body);
        assert_eq!(queued[0].1.kept_ms, original.kept_ms);
        assert_eq!(queued[0].1.record_deletion, Some(original_delete));
        read_on(&mut restored).await;
        assert!(matches!(
            restored.kept_batch(queued[0].0).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Dropped {
                reason: crate::app::KeptBatchDrop::Refused { .. },
                ..
            })
        ));
    })
    .await;
}

#[tokio::test]
async fn test_record_publication_qualifies_the_value_before_its_conditional_send() {
    use std::sync::atomic::Ordering::SeqCst;
    Box::pin(async {
        let s = Setup::new();
        s.protocol.qualify_items.store(true, SeqCst);
        s.protocol.publish_records.store(true, SeqCst);
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let target = s.target("n1");
        let key = reader.record_key(&target).unwrap();
        let original = value(&["n1", "first"]);
        writer.put_record(&target, &original, vec![]).await.unwrap();
        read_on(&mut reader).await;
        *s.protocol.replacement_value.lock().unwrap() = Some(value(&["n2", "first"]));
        let deleted = writer.delete_record(&target, vec![]).await.unwrap();
        let before = s.w.dispatch.applied().len();
        read_on(&mut reader).await;
        let duty = replacement_at(&reader, &key).unwrap();
        assert!(duty.pending.is_none());
        assert!(reader.service_cursor().seq < deleted.version.version);
        assert_eq!(s.w.dispatch.applied().len(), before);

        *s.protocol.replacement_value.lock().unwrap() = None;
        read_on(&mut reader).await;
        assert!(replacement_at(&reader, &key).is_none());
        let RecordRead::Fresh(restored) = reader.read_record_fresh(&target).await.unwrap() else {
            panic!("expected the applied restoration");
        };
        assert_eq!(restored.writer, reader.app_id());
        assert_eq!(restored.content.value(), Some(original.as_slice()));
        assert_eq!(reader.record_seen(&key).await.unwrap(), Some(original));
        assert_eq!(s.w.dispatch.applied().len(), before + 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_restore_keeps_positions_apart_by_generation() {
    // A hold of the restored generation and an earlier one at the same `seq` belong to two
    // sequences: only the restored generation's protects, so the restore takes both.
    Box::pin(async {
        let s = Setup::new();
        let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
        let key = reader.record_key(&target).unwrap();
        read_on(&mut reader).await;
        let older = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&older.to_bytes().unwrap()).unwrap();
        // The same delete, as a hold of generation 2 at the same position, beside it.
        let mut later = value["put_backs"][0].clone();
        later["observation"]["generation"] = json!(2);
        later["observation"]["delete"]["version"][0] = json!(2);
        value["put_backs"].as_array_mut().unwrap().push(later);
        value["meta"]["generation"] = json!(2);
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let restored = App::restore(
            s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &edited,
        )
        .await;
        let restored = restored.unwrap();
        let held: Vec<_> = restored
            .state
            .put_backs
            .values()
            .filter(|hold| hold.observation.key == key)
            .map(|hold| (hold.observation.generation, hold.protects))
            .collect();
        assert!(held.contains(&(1, false)), "{held:?}");
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_furthest_sent_counts_a_move_its_hold_or_batch_still_says() {
    // A replacement's first send carried the cursor through the delete, its answer
    // unknown: the move counts as sent while its hold stands, also across a generation of
    // the same sequence, and while its batch is kept after the hold ended (Dispatch spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        }])
        .await;
        let seq = replacement_at(&reader, &key).unwrap().observation.seq;
        assert!(reader.cursor().seq < seq && reader.state.cursor.sent < seq);
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        reader.state.cursor.generation += 1;
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        reader.state.cursor.generation -= 1;
        // Ended at a key change, its batch kept while the resend goes unanswered.
        let changed = change_the_key_in_place(&s);
        for _ in 0..6 {
            changed.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert!(replacement_at(&reader, &key).is_none());
        assert!(matches!(
            reader.kept_batch(batch_id).await.unwrap(),
            Some(crate::app::KeptBatchStatus::Kept { .. })
        ));
        assert!(reader.state.cursor.sent < seq);
        assert_eq!(reader.furthest_sent().await.unwrap(), seq);
        // The move is read from its index, which goes with the batch.
        assert_eq!(kept_moves(&reader).await, vec![seq]);
        let (_, pending) = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == batch_id)
            .unwrap();
        let mut tx = reader.tx().unwrap();
        reader
            .end_kept_batch(
                &batch_id,
                &pending,
                crate::app::kept::Ended::Dropped(crate::app::KeptBatchDrop::Uncertain),
                &mut tx,
            )
            .unwrap();
        reader.commit(tx).await.unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

/// The cursor moves the kept batches carry, from their index.
async fn kept_moves(app: &App) -> Vec<u64> {
    app.reader()
        .scan::<u64>(crate::app::batch::MOVE_PREFIX)
        .await
        .unwrap()
        .into_iter()
        .map(|(_, seq)| seq)
        .collect()
}

#[tokio::test]
async fn test_record_put_back_kept_batch_rewrites_keep_its_move_index() {
    // Every write of a kept batch writes its cursor move's index with it: a rewrite keeps
    // the move, and one without a move takes the index away.
    Box::pin(async {
        let (_s, mut reader, _, batch_id, _) = kept_with_a_move().await;
        let (_, mut pending) = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .find(|(id, _)| *id == batch_id)
            .unwrap();
        let seq = pending.cursor_seq.unwrap();
        let mut tx = reader.tx().unwrap();
        App::keep_signed_again(&batch_id, &pending, &mut tx).unwrap();
        reader.commit(tx).await.unwrap();
        assert_eq!(kept_moves(&reader).await, vec![seq]);
        pending.cursor_seq = None;
        let mut tx = reader.tx().unwrap();
        crate::app::batch::put_kept(&mut tx, &batch_id, &pending).unwrap();
        reader.commit(tx).await.unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_kept_move_goes_when_the_app_leaves() {
    // A departed app keeps no batch, nor the cursor move one carried.
    Box::pin(async {
        let (_s, mut reader, _, _, _) = kept_with_a_move().await;
        assert_eq!(kept_moves(&reader).await.len(), 1);
        reader
            .leave(crate::app::LeaveMode::Immediate(
                crate::app::UserConfirmed::new(),
            ))
            .await
            .unwrap();
        assert!(kept_moves(&reader).await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_failed_observation_of_an_earlier_generation_tells_no_wait() {
    // The owner's observation of a hold of an earlier generation fails: the hold waits for
    // the observation again, and no wait is told for it, since it can only end (Dispatch spec
    // 10.3). Its next observation ends it, and its owner is told.
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    let held = reader.state.put_backs.get_mut(&id).unwrap();
    held.observing = true;
    held.waited = false;
    reader.state.meta.generation += 1;
    let told = waits_count(
        &reader.unacknowledged_events_for("sample").await.unwrap(),
        &key,
    );
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.observe_deletes.store(true, SeqCst);
    s.protocol.observation_unavailable.store(true, SeqCst);
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let mut tx = reader.tx().unwrap();
    reader.take_put_back_observation(hold, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).unwrap().observing);
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&events, &key), told, "{events:?}");
    // The owner asks again to hold it: the hold ends, and it is told so.
    s.protocol.observation_unavailable.store(false, SeqCst);
    s.protocol.hold_deletes.store(true, SeqCst);
    let hold = replacement_at(&reader, &key).unwrap().clone();
    let mut tx = reader.tx().unwrap();
    reader.take_put_back_observation(hold, &mut tx).unwrap();
    reader.commit(tx).await.unwrap();
    assert!(replacement_at(&reader, &key).is_none());
    let events = reader.unacknowledged_events_for("sample").await.unwrap();
    assert_eq!(waits_count(&events, &key), told, "{events:?}");
    assert_eq!(ended_by_generation_count(&events, &key), 1);
}

fn waits_count(events: &[AppEvent], key: &[u8; 32]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::PutBackWaits { key: k, .. } if k == key))
        .count()
}

#[tokio::test]
async fn test_record_put_back_holds_ended_per_commit_are_bounded() {
    // A commit ends at most so many holds of earlier generations, so a generation change
    // always fits one commit; the holds left over are ended by the next tries.
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let targets = [s.target("protected"), s.target("protected-second")];
    for target in &targets {
        writer
            .put_record(target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol
        .hold_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    assert!(
        keys.iter()
            .all(|key| replacement_at(&reader, key).is_some())
    );
    reader.state.meta.generation += 1;
    let mut tx = reader.tx().unwrap();
    reader
        .end_earlier_put_backs_within(1, &mut tx)
        .await
        .unwrap();
    reader.commit(tx).await.unwrap();
    let left: Vec<_> = keys
        .iter()
        .filter(|key| replacement_at(&reader, key).is_some())
        .collect();
    assert_eq!(left.len(), 1);
    let hold = replacement_at(&reader, left[0]).unwrap().clone();
    reader.try_put_back(hold).await.unwrap();
    assert!(
        keys.iter()
            .all(|key| replacement_at(&reader, key).is_none())
    );
}

#[tokio::test]
async fn test_record_put_back_release_keeps_the_move_an_unanswered_replacement_carried() {
    // A replacement applied at the Dispatch, its answer lost, then released by its owner: the
    // cursor move its first send carried stays counted, so the page that shows it tells
    // nothing ahead and nothing missed (Dispatch spec 8.3).
    Box::pin(async {
        let (s, mut reader, _, _, key, _) = replacement_sent(vec![
            Fault::LoseAnswer { path: "ops".into() },
            Fault::Unreachable {
                path: "feed".into(),
                after: 0,
            },
        ])
        .await;
        let hold = replacement_at(&reader, &key).unwrap().clone();
        assert!(hold.cursor_generation.is_some());
        let seq = hold.observation.seq;
        s.protocol
            .publish_records
            .store(false, std::sync::atomic::Ordering::SeqCst);
        s.protocol
            .observe_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        reader
            .release_put_back(
                &key,
                hold.observation.delete.version,
                &hold.observation.delete.item_hash,
            )
            .await
            .unwrap();
        assert!(replacement_at(&reader, &key).is_none());
        assert_eq!(reader.state.cursor.sent, seq);
        let events = read_put_back_events(&mut reader, 3).await;
        assert!(
            !events.iter().any(|e| matches!(
                e,
                AppEvent::HeldCursorAhead { .. } | AppEvent::Missed { .. }
            )),
            "{events:?}"
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_goes_while_a_call_waits_at_every_read() {
    // Each read ends as early as it may, and still tries one record to put back.
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    assert!(replacement_at(&reader, &key).is_some());
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    let sent = s.w.dispatch.record_writes_sent();
    let calls = crate::app::WaitingCalls::default();
    let _waiting = calls.add();
    for _ in 0..3 {
        reader.receive_until_called(&calls).await.unwrap();
    }
    assert_eq!(s.w.dispatch.record_writes_sent(), sent + 1);
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_record_put_back_hold_of_an_earlier_generation_waiting_for_a_cursor_is_tried() {
    // A restored hold still waiting for its first verified cursor, of a generation the app
    // has left: the retries try it, so it ends instead of staying.
    let s = Setup::new();
    let (_writer, mut reader, target, _) = delete_for_put_back(&s).await;
    let key = reader.record_key(&target).unwrap();
    read_on(&mut reader).await;
    let id = replacement_at(&reader, &key).unwrap().observation.id();
    reader.state.put_backs.get_mut(&id).unwrap().needs_cursor = true;
    reader.state.meta.generation += 1;
    let budget = reader.begin_budget();
    let mut attempted = std::collections::BTreeSet::new();
    reader
        .retry_put_backs(&mut attempted, &budget)
        .await
        .unwrap();
    assert!(replacement_at(&reader, &key).is_none());
}

#[tokio::test]
async fn test_record_put_back_older_backup_in_place_tells_the_gap_a_kept_move_hides() {
    // An older backup restored in place takes the cursor back while the store's kept
    // replacement carried a move from further on: that move counts no further than one past
    // the restored cursor, so the gap the service shows is told (Dispatch spec 8.3, 12.4).
    Box::pin(async {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let target = s.target("protected");
        writer
            .put_record(&target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
        read_on(&mut reader).await;
        let older = reader.backup().await.unwrap();
        let me = reader.app_id();
        for n in 0..3 {
            super::moves::note_at(&s.w, &s.w.dispatch, me, &format!("after the backup {n}"));
        }
        read_on(&mut reader).await;
        s.protocol
            .hold_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        writer.delete_record(&target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        read_on(&mut reader).await;
        let key = reader.record_key(&target).unwrap();
        s.protocol
            .hold_deletes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.w.dispatch
            .fail_next(Fault::LoseAnswer { path: "ops".into() });
        s.w.dispatch.fail_next(Fault::Unreachable {
            path: "feed".into(),
            after: 0,
        });
        let _ = reader.receive_and_look_up(None).await;
        assert!(
            replacement_at(&reader, &key)
                .unwrap()
                .cursor_generation
                .is_some()
        );
        let changed = change_the_key_in_place(&s);
        for _ in 0..12 {
            changed.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert!(
            reader
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(_, pending)| pending.cursor_seq.is_some())
        );
        drop(reader);
        changed.lock().faults.clear();
        let mut restored = App::restore(s.env(), s.protocol.clone(), World::config(), &older)
            .await
            .unwrap();
        s.protocol.sample.missed.lock().unwrap().clear();
        let events = read_put_back_events(&mut restored, 4).await;
        // The protocol is handed the gap from the restored cursor on.
        assert!(
            !s.protocol.sample.missed.lock().unwrap().is_empty(),
            "{events:?}"
        );
    })
    .await;
}

/// A reader whose replacement went at generation 1, applied and its answer lost, then kept
/// across a key change with its resend unanswered: the kept batch carries its cursor move.
async fn kept_with_a_move() -> (
    Setup,
    App,
    [u8; 32],
    [u8; 16],
    Arc<crate::testing::ScriptedDispatch>,
) {
    let (s, mut reader, _, _, key, batch_id) = replacement_sent(vec![
        Fault::LoseAnswer { path: "ops".into() },
        Fault::Unreachable {
            path: "feed".into(),
            after: 0,
        },
    ])
    .await;
    let changed = change_the_key_in_place(&s);
    for _ in 0..12 {
        changed.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    reader.refresh_identity().await.unwrap();
    let _ = reader.follow_provider().await;
    assert!(
        reader
            .kept_batches()
            .await
            .unwrap()
            .iter()
            .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
    );
    changed.lock().faults.clear();
    // The follow's unanswered commit leaves the app to read its store again.
    let id = reader.app_id();
    drop(reader);
    let reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    (s, reader, key, batch_id, changed)
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_move_must_be_its_delete() {
    // A settlement's cursor move goes through its own delete, never past it: a backup whose
    // settlement says otherwise is refused.
    Box::pin(async {
        let (s, mut reader, _, _, _) = kept_with_a_move().await;
        let backup = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
        let seq = value["record_settlements"][0]["cursor_seq"]
            .as_u64()
            .unwrap();
        value["record_settlements"][0]["cursor_seq"] = json!(seq + 5);
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let fresh = || s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>);
        assert!(
            App::restore(fresh(), s.protocol.clone(), World::config(), &backup)
                .await
                .is_ok()
        );
        assert!(
            App::restore(fresh(), s.protocol.clone(), World::config(), &edited)
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_copies_keep_the_move() {
    // The backup's copy of a settlement forgot the move the store's copy keeps: the restore
    // in place keeps the move.
    Box::pin(async {
        let (s, mut reader, _, batch_id, _) = kept_with_a_move().await;
        let backup = reader.backup().await.unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
        value["record_settlements"][0]
            .as_object_mut()
            .unwrap()
            .remove("cursor_seq");
        let edited =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        drop(reader);
        let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &edited)
            .await
            .unwrap();
        assert!(
            restored
                .kept_batches()
                .await
                .unwrap()
                .iter()
                .any(|(id, pending)| *id == batch_id && pending.cursor_seq.is_some())
        );
        assert_eq!(kept_moves(&restored).await.len(), 1);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_restored_settlement_of_a_lost_sequence_is_dropped() {
    // A store holds a settlement of generation 1; the backup restored in place over it comes
    // after a loss that ended that sequence. No answer can settle it there: it is dropped, of
    // unknown outcome, and counts no cursor move (Dispatch spec 12.6).
    use super::moves::{NEXT, next_key, publish_at};
    Box::pin(async {
        let (s, mut reader, _, batch_id, changed) = kept_with_a_move().await;
        let at_two = reader.backup().await.unwrap();
        let other = Arc::new(MemoryStore::new());
        let copy = App::restore(
            s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &at_two,
        )
        .await
        .unwrap();
        drop(copy);
        // Generation 2 is lost; the reader follows to generation 3.
        s.w.clock.advance_ms(60_000);
        let signing = next_key();
        let next = crate::testing::ScriptedDispatch::recovering(
            &s.w.alice,
            signing.to_bytes(),
            Arc::clone(&s.w.clock),
            3,
            2,
        )
        .unwrap();
        s.router.add_dispatch(NEXT, &next);
        publish_at(
            &s.w,
            &next,
            pubky_dispatch_core::records::Inbox::new(NEXT, signing.verifying_key().to_bytes()),
            3,
            Some(2),
        );
        changed.lock().not_hosted_unpinned = true;
        reader.refresh_identity().await.unwrap();
        let _ = reader.follow_provider().await;
        assert_eq!(reader.cursor().generation, 3);
        let at_three = reader.backup().await.unwrap();
        // The backup carries the same settlement as the store, as one taken after the loss
        // was learned and before it was followed: the two copies end once.
        let mut value: serde_json::Value =
            serde_json::from_slice(&at_three.to_bytes().unwrap()).unwrap();
        let earlier: serde_json::Value =
            serde_json::from_slice(&at_two.to_bytes().unwrap()).unwrap();
        value["record_settlements"] = earlier["record_settlements"].clone();
        // Taken before the loss was followed, it carries no duty of that loss yet.
        value["duties"] = json!([]);
        let at_three =
            crate::app::AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap()).unwrap();
        let mut restored = App::restore(
            s.env_on(Arc::clone(&other) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            &at_three,
        )
        .await
        .unwrap();
        let told = restored
            .unacknowledged_events()
            .await
            .unwrap()
            .into_iter()
            .filter(
                |e| matches!(e, AppEvent::KeptBatchDropped { batch_id: b, .. } if *b == batch_id),
            )
            .count();
        assert_eq!(told, 1);
        let status = restored.kept_batch(batch_id).await.unwrap();
        assert!(
            matches!(
                &status,
                Some(crate::app::KeptBatchStatus::Dropped {
                    reason: crate::app::KeptBatchDrop::Uncertain,
                    ..
                })
            ),
            "{status:?}"
        );
        assert_eq!(restored.state.cursor.sent, 0);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_holds_ended_first_are_those_with_a_replacement_sent() {
    // Within the bound, a hold with a replacement sent ends first, whatever its key: its
    // outcome is the one to settle. The rest end after a restart, at their tries.
    Box::pin(async {
        let s = Setup::new();
        let mut writer = s.join("wallet").await;
        let mut reader = s.join("phone").await;
        let sent_target = s.target("protected");
        let sent_key = reader.record_key(&sent_target).unwrap();
        let waiting_target = (0..64)
            .map(|n| s.target(&format!("first-{n}")))
            .find(|target| reader.record_key(target).unwrap() < sent_key)
            .unwrap();
        let waiting_key = reader.record_key(&waiting_target).unwrap();
        for target in [&sent_target, &waiting_target] {
            writer
                .put_record(target, &value(&["trusted"]), vec![])
                .await
                .unwrap();
        }
        read_on(&mut reader).await;
        s.protocol
            .hold_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        writer.delete_record(&sent_target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        read_on(&mut reader).await;
        s.protocol
            .hold_deletes
            .store(false, std::sync::atomic::Ordering::SeqCst);
        s.protocol
            .publish_records
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = reader.receive(None).await;
        assert!(
            replacement_at(&reader, &sent_key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
        s.protocol
            .publish_records
            .store(false, std::sync::atomic::Ordering::SeqCst);
        s.protocol
            .hold_deletes
            .store(true, std::sync::atomic::Ordering::SeqCst);
        s.w.dispatch.lock().faults.clear();
        writer.delete_record(&waiting_target, vec![]).await.unwrap();
        read_on(&mut writer).await;
        for _ in 0..8 {
            s.w.dispatch.fail_next(Fault::Unanswered {
                path: "ops".into(),
                after: 0,
            });
        }
        let _ = reader.receive(None).await;
        s.w.dispatch.lock().faults.clear();
        let id = reader.app_id();
        drop(reader);
        let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert!(replacement_at(&reader, &waiting_key).is_some());
        assert!(
            replacement_at(&reader, &sent_key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
        reader.state.meta.generation += 1;
        let mut tx = reader.tx().unwrap();
        reader
            .end_earlier_put_backs_within(1, &mut tx)
            .await
            .unwrap();
        reader.commit(tx).await.unwrap();
        assert!(replacement_at(&reader, &sent_key).is_none());
        assert!(replacement_at(&reader, &waiting_key).is_some());
        // Across a restart: the hold left over is ended by the next try that meets it.
        let id = reader.app_id();
        let mut meta = reader.state.meta.clone();
        drop(reader);
        let mut reloaded = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        assert!(replacement_at(&reloaded, &waiting_key).is_some());
        meta.generation = reloaded.state.meta.generation + 1;
        reloaded.state.meta.generation = meta.generation;
        let hold = replacement_at(&reloaded, &waiting_key).unwrap().clone();
        reloaded.try_put_back(hold).await.unwrap();
        assert!(replacement_at(&reloaded, &waiting_key).is_none());
    })
    .await;
}

/// A reader with two holds, each with a replacement sent and unanswered, loaded again
/// after the unanswered commits, with its generation moved past them.
async fn two_replacements_sent() -> (Setup, App, [[u8; 32]; 2]) {
    let (s, reader, keys) = replacements_sent(&[0, 0]).await;
    (s, reader, [keys[0], keys[1]])
}

/// A reader with a hold per entry of `padding`, each with a replacement sent and
/// unanswered, loaded again after the unanswered commits, with its generation moved past
/// them. The keys come back in their order, the order a generation change ends them in,
/// and the n-th key's record holds `padding[n]` bytes more.
async fn replacements_sent(padding: &[usize]) -> (Setup, App, Vec<[u8; 32]>) {
    use std::sync::atomic::Ordering::SeqCst;
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let mut targets: Vec<_> = (0..padding.len())
        .map(|n| {
            s.target(
                if n == 0 {
                    "protected".to_owned()
                } else {
                    format!("protected-{n}")
                }
                .as_str(),
            )
        })
        .collect();
    targets.sort_by_key(|target| reader.record_key(target).unwrap());
    for (target, extra) in targets.iter().zip(padding) {
        let pad = "p".repeat(*extra);
        writer
            .put_record(target, &value(&["trusted", &pad]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol.hold_deletes.store(true, SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    s.protocol.hold_deletes.store(false, SeqCst);
    s.protocol.publish_records.store(true, SeqCst);
    for _ in 0..8 * padding.len() {
        s.w.dispatch.fail_next(Fault::Unanswered {
            path: "ops".into(),
            after: 0,
        });
    }
    for _ in 0..padding.len() {
        let _ = reader.receive_known(None).await;
    }
    s.w.dispatch.lock().faults.clear();
    let id = reader.app_id();
    drop(reader);
    let mut reader = App::load(s.env(), s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    for key in &keys {
        assert!(
            replacement_at(&reader, key)
                .and_then(|hold| hold.pending.as_ref())
                .is_some_and(|pending| pending.kept_ms.is_some())
        );
    }
    reader.state.meta.generation += 1;
    (s, reader, keys)
}

/// The kept batches `tx` stages, by ID, but `but`.
fn staged_kept(tx: &crate::app::state::Tx, but: &str) -> Vec<crate::app::batch::PendingBatch> {
    tx.pending_put_keys(crate::app::batch::PENDING_PREFIX)
        .into_iter()
        .filter(|id| id != but)
        .map(|id| {
            tx.pending_get(&format!("{}{id}", crate::app::batch::PENDING_PREFIX))
                .unwrap()
                .unwrap()
                .unwrap()
        })
        .collect()
}

#[tokio::test]
async fn test_record_put_back_replacements_kept_in_one_commit_keep_their_order() {
    // Two replacements kept in the generation change's one commit each take their own
    // creation number, in turn: no write overtakes an earlier one.
    Box::pin(async {
        let (_s, mut reader, keys) = two_replacements_sent().await;
        let mut tx = reader.tx().unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        let mut numbers: Vec<u64> = staged_kept(&tx, "")
            .iter()
            .map(|pending| pending.queued_n)
            .collect();
        numbers.sort_unstable();
        assert_eq!(numbers.len(), 2);
        assert_eq!(numbers[1], numbers[0] + 1);
        reader.commit(tx).await.unwrap();
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacements_kept_in_one_commit_share_the_room() {
    // The kept batches have room for one of the two replacements: the commit keeps one and
    // drops the other, of unknown outcome, so the kept batches stay within their cap.
    Box::pin(async {
        let (_s, mut reader, keys) = two_replacements_sent().await;
        let sizes: Vec<usize> = keys
            .iter()
            .map(|key| {
                let pending = replacement_at(&reader, key)
                    .unwrap()
                    .pending
                    .clone()
                    .unwrap();
                crate::app::state::encode(&pending).unwrap().len()
            })
            .collect();
        let (small, large) = (*sizes.iter().min().unwrap(), *sizes.iter().max().unwrap());
        assert!(small > 1024, "{sizes:?}");
        // A kept batch staged first leaves room for the larger replacement, with what it
        // gains in the change, and not for both.
        let room = large + small / 2;
        let mut filler = replacement_at(&reader, &keys[0])
            .unwrap()
            .pending
            .clone()
            .unwrap();
        let target = crate::app::batch::MAX_KEPT_BATCHES_BYTES - room;
        let mut pad = target * 3 / 4;
        loop {
            filler.local = vec![crate::app::LocalWrite::Put {
                key: b"pad".to_vec(),
                value: vec![1; pad],
            }];
            let len = crate::app::state::encode(&filler).unwrap().len();
            if len <= target && target - len < 8 {
                break;
            }
            pad = if len > target {
                pad - (len - target).div_ceil(2)
            } else {
                pad + (target - len) * 3 / 4
            };
        }
        let mut tx = reader.tx().unwrap();
        let filler_id = "filler";
        tx.put(
            &format!("{}{filler_id}", crate::app::batch::PENDING_PREFIX),
            &filler,
        )
        .unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        assert_eq!(staged_kept(&tx, filler_id).len(), 1);
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_replacement_refused_room_leaves_it_for_a_smaller_one() {
    // The kept batches have room for the first and the last of three replacements, not the
    // middle one: the refused one takes no room and no creation number, so the smaller one
    // after it is kept, numbered next, with its cursor move indexed.
    Box::pin(async {
        let (_s, mut reader, keys) = replacements_sent(&[0, 4096, 0]).await;
        let sizes: Vec<usize> = keys
            .iter()
            .map(|key| {
                let pending = replacement_at(&reader, key)
                    .unwrap()
                    .pending
                    .clone()
                    .unwrap();
                crate::app::state::encode(&pending).unwrap().len()
            })
            .collect();
        assert!(sizes[1] > sizes[2] + 2048, "{sizes:?}");
        // Room for the first and the last, with what they gain in the change, not for the
        // first and the middle.
        let room = sizes[0] + sizes[2] + 1024;
        assert!(room < sizes[0] + sizes[1]);
        let mut filler = replacement_at(&reader, &keys[0])
            .unwrap()
            .pending
            .clone()
            .unwrap();
        filler.cursor_seq = None;
        let target = crate::app::batch::MAX_KEPT_BATCHES_BYTES - room;
        let mut pad = target * 3 / 4;
        loop {
            filler.local = vec![crate::app::LocalWrite::Put {
                key: b"pad".to_vec(),
                value: vec![1; pad],
            }];
            let len = crate::app::state::encode(&filler).unwrap().len();
            if len <= target && target - len < 8 {
                break;
            }
            pad = if len > target {
                pad - (len - target).div_ceil(2)
            } else {
                pad + (target - len) * 3 / 4
            };
        }
        let next = reader
            .reader()
            .get::<u64>(crate::app::batch::KEPT_NEXT)
            .await
            .unwrap()
            .unwrap_or(0);
        let filler_id = [9u8; 16];
        let mut tx = reader.tx().unwrap();
        crate::app::batch::put_kept(&mut tx, &filler_id, &filler).unwrap();
        reader.end_earlier_put_backs(&mut tx).await.unwrap();
        reader.commit(tx).await.unwrap();
        assert!(
            keys.iter()
                .all(|key| replacement_at(&reader, key).is_none())
        );
        let kept: Vec<_> = reader
            .kept_batches()
            .await
            .unwrap()
            .into_iter()
            .filter(|(id, _)| *id != filler_id)
            .map(|(_, pending)| pending)
            .collect();
        assert_eq!(kept.len(), 2);
        let mut numbers: Vec<u64> = kept.iter().map(|pending| pending.queued_n).collect();
        numbers.sort_unstable();
        assert_eq!(numbers, vec![next, next + 1]);
        assert_eq!(
            reader
                .reader()
                .get::<u64>(crate::app::batch::KEPT_NEXT)
                .await
                .unwrap(),
            Some(next + 2)
        );
        let mut moves: Vec<u64> = kept
            .iter()
            .filter_map(|pending| pending.cursor_seq)
            .collect();
        moves.sort_unstable();
        let mut indexed = kept_moves(&reader).await;
        indexed.sort_unstable();
        assert_eq!(indexed, moves);
    })
    .await;
}

#[tokio::test]
async fn test_record_put_back_try_ends_only_the_hold_it_meets() {
    // A try that meets a hold of an earlier generation ends that hold alone: its commit
    // stays small, and the others end at their own tries.
    let s = Setup::new();
    let mut writer = s.join("wallet").await;
    let mut reader = s.join("phone").await;
    let targets = [s.target("protected"), s.target("protected-second")];
    for target in &targets {
        writer
            .put_record(target, &value(&["trusted"]), vec![])
            .await
            .unwrap();
    }
    read_on(&mut reader).await;
    s.protocol
        .hold_deletes
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for target in &targets {
        writer.delete_record(target, vec![]).await.unwrap();
    }
    read_on(&mut writer).await;
    read_on(&mut reader).await;
    let keys: Vec<_> = targets
        .iter()
        .map(|target| reader.record_key(target).unwrap())
        .collect();
    reader.state.meta.generation += 1;
    let hold = replacement_at(&reader, &keys[1]).unwrap().clone();
    reader.try_put_back(hold).await.unwrap();
    assert!(replacement_at(&reader, &keys[1]).is_none());
    assert!(replacement_at(&reader, &keys[0]).is_some());
}

#[test]
fn test_record_put_back_holds_ended_per_commit_fit_one_commit() {
    // The most holds one commit ends, each writing well under 4 KiB (its duty, its receipt,
    // the hold's deletion and a dropped batch's end), beside every kept batch, stay within
    // one commit, so a generation change always commits.
    let per_hold = 4096u64;
    let ended = u64::try_from(super::super::put_back::MAX_HOLDS_ENDED_PER_COMMIT).unwrap();
    let kept = u64::try_from(crate::app::MAX_KEPT_BATCHES_BYTES).unwrap();
    assert!(ended > 1);
    assert!(ended * per_hold + kept < crate::store::MAX_BATCH_BYTES);
}

/// `app` tells `msg_id` given up, its delivery unknown, while its outbox still holds it.
async fn give_up_unknown(app: &mut App, msg_id: &str) {
    let mut tx = app.tx().unwrap();
    app.keep_duty(
        &mut tx,
        crate::app::events::Duty::DeliveryUnknown {
            msg_id: msg_id.to_owned(),
        },
    )
    .unwrap();
    app.commit(tx).await.unwrap();
}

fn told_unknown(events: &[AppEvent], msg_id: &str) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, AppEvent::DeliveryUnknown { msg_id: m, .. } if m == msg_id))
        .count()
}

#[tokio::test]
async fn test_restore_duties_carried_give_up_is_not_delivered_again() {
    // A give-up the backup carries as a duty event: the restored outbox doesn't deliver
    // the message, and tells it once (Dispatch spec 12.4).
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let msg_id = app.queue(s.note("given up")).await.unwrap();
    give_up_unknown(&mut app, &msg_id).await;
    let backup = app.backup().await.unwrap();
    assert!(backup.outbox.iter().any(|item| item.msg_id() == msg_id));
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    restored.flush_outbox().await.unwrap();
    assert!(s.peer.received().is_empty());
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(told_unknown(&events, &msg_id), 1, "{events:?}");
}

#[tokio::test]
async fn test_restore_duties_give_up_past_the_outbox_budget_is_not_named_left_out() {
    // A message past the carried outbox's budget whose give-up the backup carries isn't
    // also named left out: the restore tells it once, as the give-up it is.
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    let text = "x".repeat(40_000);
    let mut last = String::new();
    loop {
        for _ in 0..10 {
            s.w.clock.advance_ms(1);
            last = app.queue(s.note(&text)).await.unwrap();
        }
        if !app.backup().await.unwrap().outbox_left_out.is_empty() {
            break;
        }
    }
    give_up_unknown(&mut app, &last).await;
    let backup = app.backup().await.unwrap();
    assert!(!backup.outbox_left_out.iter().any(|(id, _)| *id == last));
    assert!(!backup.outbox.iter().any(|item| item.msg_id() == last));
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    let events = restored.unacknowledged_events().await.unwrap();
    assert_eq!(told_unknown(&events, &last), 1, "{events:?}");
}

#[tokio::test]
async fn test_scope_reduction_cuts_off_receive_key_and_triggers_immediate_rotation() {
    // A renewal removing any scope cuts off the app's earlier receive keys at the renewing
    // delivery, advances `apps_version`, answers pre-reduction envelopes with `409 stale_key`
    // (`not_current` until the app re-registers, `added_apps` with the updated record and new
    // receive key once it does), and makes the app rotate immediately upon taking the reduced
    // certificate without waiting for the rotation interval or an opened envelope (Dispatch
    // spec 3.2, 3.6, 12.2; wire 3.8, 6.2, 7.6).
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let mut phone = join_scoped(&s, "phone", &["sample-a", "sample-c"]).await;
    let wallet_id = wallet.cert().app_id();
    let wallet_id_text = pubky_dispatch_core::enc::zbase32_encode(&wallet_id);

    // Note wallet's pre-reduction receive key (n = 0) and apps_version.
    let apps_version_before = s.w.dispatch.apps_version();
    let old_rk = wallet
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .find(|k| k.key.n == 0)
        .expect("initial receive key");

    // Deliver a scope-removing reduction for wallet (removes `sample-a`, keeps `sample-c`).
    // Advance only 1 second (well below the 24-hour rotation interval), and wallet has opened
    // zero envelopes.
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

    // 1. Immediately after the renewing delivery (before wallet comes online):
    //    `apps_version` advanced, wallet has no current receive key, and an envelope wrapped
    //    to wallet's pre-reduction kid gets `409 stale_key` with wallet in `not_current`.
    assert_eq!(s.w.dispatch.apps_version(), apps_version_before + 1);
    let phone_rk = phone
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .find(|k| k.key.n == 0)
        .expect("phone key");
    let stale_env = pubky_dispatch_core::envelope::seal(
        &s.w.alice.public(),
        &[
            pubky_dispatch_core::envelope::Recipient::new(old_rk.key.public),
            pubky_dispatch_core::envelope::Recipient::new(phone_rk.key.public),
        ],
        b"sealed-before-reduction",
        false,
    )
    .unwrap();
    let phone_client = crate::client::DispatchClient::new(
        crate::testing::DISPATCH_ORIGIN,
        s.w.alice.public(),
        crate::client::Credentials::App {
            identity: s.w.alice.public(),
            keys: app_keys("phone"),
            cert: phone.cert().clone(),
        },
        Some(s.w.dispatch.service_key()),
        s.env().transport,
        s.w.clock.clone(),
    )
    .unwrap();
    let err = phone_client
        .append(stale_env.clone(), apps_version_before, None)
        .await
        .unwrap_err();
    match err {
        crate::ClientError::Dispatch {
            code: pubky_dispatch_core::http::ErrorCode::StaleKey,
            current,
            ..
        } => {
            let not_current: Vec<&str> = current["not_current"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(serde_json::Value::as_str)
                .collect();
            assert!(
                not_current.contains(&wallet_id_text.as_str()),
                "wallet must be in not_current before re-registering: {current}"
            );
            assert!(
                current["receive_keys"].as_array().unwrap().is_empty(),
                "cut-off app must not appear in receive_keys: {current}"
            );
        }
        other => panic!("expected 409 stale_key, got {other:?}"),
    }

    // 2. When wallet reads its feed (without advancing the 24h interval and with no opened
    //    envelopes), it takes the reduced certificate, delivers its updated `app.put`, and
    //    immediately rotates to receive key `n = 1`.
    let report = wallet.receive(None).await.unwrap();
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Rotated { n: 1 })),
        "scope reduction must trigger immediate rotation: {:?}",
        report.events
    );
    assert_eq!(s.w.dispatch.apps_version(), apps_version_before + 2);

    // 3. After wallet re-registered `n = 1`, a stale sender still wrapping to pre-reduction
    //    `old_kid` at `apps_version_before` gets `409 stale_key` with wallet in `added_apps`
    //    (carrying its updated `app_record` with the reduced cert and new `receive_key`), NOT
    //    in `receive_keys`.
    let err_after = phone_client
        .append(stale_env, apps_version_before, None)
        .await
        .unwrap_err();
    match err_after {
        crate::ClientError::Dispatch {
            code: pubky_dispatch_core::http::ErrorCode::StaleKey,
            current,
            ..
        } => {
            assert!(
                current["receive_keys"].as_array().unwrap().is_empty(),
                "re-registered reduced app must appear in added_apps, not receive_keys: {current}"
            );
            let added = current["added_apps"].as_array().unwrap();
            let entry = added
                .iter()
                .find(|e| e["app_id"].as_str() == Some(wallet_id_text.as_str()))
                .expect("wallet in added_apps");
            let app_rec_doc: pubky_dispatch_core::sig::SignedDoc =
                serde_json::from_value(entry["app_record"].clone()).unwrap();
            let app_rec =
                pubky_dispatch_core::records::AppRecord::verify(&app_rec_doc, &s.w.alice.public())
                    .unwrap();
            assert_eq!(app_rec.cert().hash(), renewed.hash());
            let rk_doc: pubky_dispatch_core::sig::SignedDoc =
                serde_json::from_value(entry["record"].clone()).unwrap();
            let rk =
                pubky_dispatch_core::records::ReceiveKeyRecord::verify(&rk_doc, app_rec.cert())
                    .unwrap();
            assert_eq!(rk.n(), 1);
        }
        other => panic!("expected 409 stale_key with added_apps, got {other:?}"),
    }

    // 4. Reading past the `n = 1` registration deletes the retired pre-reduction key `n = 0`.
    wallet.receive(None).await.unwrap();
    let remaining_ns: Vec<u64> = wallet
        .backup()
        .await
        .unwrap()
        .receive_keys
        .into_iter()
        .map(|k| k.key.n)
        .collect();
    assert_eq!(remaining_ns, vec![1]);
}

#[tokio::test]
async fn test_restore_from_older_backup_after_scope_reduction_registers_above_the_cutoff() {
    // An app registers n = 0..3, a scope-removing renewal cuts off n = 3 (leaving no current
    // receive key in the directory), and the app is restored from an older backup holding only
    // n = 0 (Dispatch spec 3.6, 12.4; Dispatch wire 6.2). The restored app must discover the
    // cutoff floor (`current.highest_n = 3`), register n = 4 above it, take its earlier
    // registrations n = 1..3 as its own, and go on.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    // Take a backup while the app only holds receive key n = 0.
    let old_backup = wallet.backup().await.unwrap();
    assert_eq!(
        old_backup
            .receive_keys
            .iter()
            .map(|k| k.key.n)
            .collect::<Vec<_>>(),
        vec![0]
    );

    // Rotate through n = 1, 2, 3 after the backup.
    for expected_n in 1..=3 {
        s.w.clock.advance_ms(1_000);
        assert!(wallet.rotate().await.unwrap());
        assert!(wallet.state.receive_keys.contains_key(&expected_n));
    }

    // Deliver a scope-removing renewal cutting off n = 3 while the app hasn't updated yet.
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, None));
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    drop(wallet);

    // Restore from the older backup (holding only n = 0 and the pre-reduction certificate).
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &old_backup,
    )
    .await
    .unwrap();

    // The first read finds the reduced certificate ahead in the feed, delivers app.put with
    // it, learns `highest_n = 3` from the 409 conflict, and registers n = 4; then it reads
    // the feed from the restored cursor.
    let report = restored.receive(None).await.unwrap();
    assert!(restored.alarm().is_none(), "alarm: {:?}", restored.alarm());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert!(
        restored.state.receive_keys.contains_key(&4),
        "expected n = 4 registered above cutoff n = 3, got {:?}",
        restored.state.receive_keys.keys().collect::<Vec<_>>()
    );
    assert!(
        report
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::Rotated { n: 4 })),
        "expected Rotated {{ n: 4 }}: {:?}",
        report.events
    );

    // The feed's registrations n = 1..3 from before key 4 are the app's own, told once.
    let second = restored.receive(None).await.unwrap();
    assert_eq!(restored.pause(), None);
    assert_eq!(taken(&restored), vec![1, 2, 3]);
    let mut told = elsewhere(&report.events);
    told.extend(elsewhere(&second.events));
    assert!(matches!(told[..], [(1, Some(_))]), "{told:?}");
}

#[tokio::test]
async fn test_restore_not_ended_by_a_key_of_its_backup_in_the_feed() {
    // The backup holds key 1 with its registration unanswered; the app registered key 2
    // after it, and a scope-removing renewal cut that off. The restored app takes its
    // certificate from the feed ahead, registers a key of its own, and then meets both keys
    // in the feed: key 1 isn't the restore's own, and key 2 is taken as the app's.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    s.w.dispatch
        .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.rotate().await.is_err());
    let backup = wallet.backup().await.unwrap();
    for _ in 0..2 {
        s.w.clock.advance_ms(1_000);
        assert!(wallet.rotate().await.unwrap());
    }
    assert_eq!(wallet.receive_key_numbers().last(), Some(&2));
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-c"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    drop(wallet);

    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    for _ in 0..2 {
        restored.receive(None).await.unwrap();
        assert_eq!(restored.pause(), None);
    }
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(restored.receive_key_numbers().last(), Some(&3));
    assert_eq!(taken(&restored), vec![2]);
    assert!(!restored.restore_key_open());
}

/// A wallet's backup, three notes sent to it since, and then a renewal that took a scope
/// from it, which cuts off its receive key: the earlier certificate no longer counts.
async fn backed_up_before_a_reduction(s: &Setup) -> (crate::app::AppBackup, Vec<u64>, AppCert) {
    let mut wallet = join_scoped(s, "wallet", &["sample-a", "sample-c"]).await;
    let backup = wallet.backup().await.unwrap();
    let me = wallet.app_id();
    let notes = (0..3).map(|_| s.w.note(me, "queued").0).collect();
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    assert!(s.w.dispatch.app(&me).receive_key.is_none());
    (backup, notes, renewed)
}

fn one_item_a_page() -> AppConfig {
    AppConfig {
        page_size: 1,
        ..World::config()
    }
}

/// `backup` restored on `store`, reading one item a page.
async fn restored_on(
    s: &Setup,
    store: &Arc<dyn StateStore>,
    backup: &crate::app::AppBackup,
) -> App {
    let env = s.env_on(Arc::clone(store));
    App::restore(env, s.protocol.clone(), one_item_a_page(), backup)
        .await
        .unwrap()
}

/// `backup` restored on a store of its own, reading one item a page.
async fn restored_by_items(s: &Setup, backup: &crate::app::AppBackup) -> App {
    let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
    restored_on(s, &store, backup).await
}

#[tokio::test]
async fn test_restore_after_a_scope_removal_hands_nothing_over_before_its_key() {
    // The service takes the restore's key only under the renewed certificate, which lies
    // ahead in the feed, behind notes of several pages: the app looks for it there, and
    // hands nothing over until its key is registered (Dispatch spec 12.4 "Receive keys").
    let s = Setup::new();
    let (backup, notes, renewed) = backed_up_before_a_reduction(&s).await;
    let mut restored = restored_by_items(&s, &backup).await;
    let start = restored.cursor();
    // The key is refused, the record goes, and the key's second registration is lost.
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 2,
    });
    assert!(restored.receive_and_look_up(None).await.is_err());
    assert_eq!(restored.cert().hash(), renewed.hash());
    assert_eq!(restored.cursor(), start);
    assert!(restored.restore_key_open());
    assert!(restored.end_reconcile_for("sample").await.is_err());

    let mut events = Vec::new();
    loop {
        let report = restored.receive_and_look_up(None).await.unwrap();
        assert!(!restored.restore_key_open());
        events.extend(report.events);
        if !report.more {
            break;
        }
    }
    for seq in notes {
        // Its sender's document doesn't list the certificate here, so the check that names it
        // is what says that the note was handled.
        assert!(
            events
                .iter()
                .any(|e| matches!(e, AppEvent::MessageDropped { seq: at, .. } if *at == seq)),
            "{seq}: {events:?}"
        );
    }
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
    assert_eq!(restored.pause(), None);
}

#[tokio::test]
async fn test_restore_look_ahead_for_its_certificate_goes_on_at_the_next_read() {
    // Each call has time for one page: the look for the certificate goes on where the last
    // one stopped, so it comes to an end however long the feed is.
    let s = Setup::new();
    let (backup, notes, renewed) = backed_up_before_a_reduction(&s).await;
    let mut restored = restored_by_items(&s, &backup).await;
    restored.config.call_budget_ms = 0;
    let start = restored.cursor();
    let mut looks = 0;
    while restored.cert().hash() != renewed.hash() {
        assert_eq!(restored.cursor(), start);
        let _ = restored.receive(None).await;
        looks += 1;
        assert!(looks < 20, "the look never ends");
    }
    assert!(looks > notes.len());
    assert!(!restored.restore_key_open());
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
}

#[tokio::test]
async fn test_restore_after_a_scope_removal_delivers_the_record_its_backup_owed() {
    // The app had taken the renewed certificate, and its record under it hadn't reached the
    // service when the backup was taken: the restore delivers it before its key.
    let s = Setup::new();
    let (backup, _, renewed) = backed_up_before_a_reduction(&s).await;
    let mut wallet = restored_by_items(&s, &backup).await;
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(wallet.receive(None).await.is_err());
    let backup = wallet.backup().await.unwrap();
    assert_eq!(backup.cert, *renewed.signed());
    let held = s.w.dispatch.app(&wallet.app_id()).record.unwrap();
    assert_ne!(held, backup.record);
    drop(wallet);

    let mut restored = restored_by_items(&s, &backup).await;
    restored.receive(None).await.unwrap();
    assert!(!restored.restore_key_open());
    assert_eq!(
        s.w.dispatch.app(&restored.app_id()).record.as_ref(),
        Some(restored.record())
    );
    assert_eq!(s.w.dispatch.app(&restored.app_id()).receive_n, Some(1));
}

/// How often `events` tell that the app took a certificate.
fn certificates_taken(events: &[AppEvent]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, AppEvent::CertificateTaken { .. }))
        .count()
}

#[tokio::test]
async fn test_restore_reads_a_reduction_the_homeserver_does_not_show_yet() {
    // The signer delivers a reduction to the service before it publishes it, after the
    // restore read its entry and before its key was registered. The service then refuses the
    // key, and the document the app holds is the one before: the app reads the directory
    // again, takes the renewal and goes on, also when it was loaded again in between
    // (Dispatch wire 3.8, Dispatch spec 12.4).
    for loaded in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let backup = wallet.backup().await.unwrap();
        let me = wallet.app_id();
        let store = Arc::new(MemoryStore::new()) as Arc<dyn StateStore>;
        let mut restored = restored_on(&s, &store, &backup).await;
        s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
            path: "ops".into(),
            after: 0,
        });
        assert!(restored.receive(None).await.is_err());
        assert!(restored.state.restore.as_ref().unwrap().key_checked);

        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let published = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
        s.w.homeserver.publish(&published).unwrap();

        if loaded {
            drop(restored);
            let env = s.env_on(Arc::clone(&store));
            restored = App::load(env, s.protocol.clone(), one_item_a_page(), me)
                .await
                .unwrap();
        }
        let report = restored.receive(None).await.unwrap();
        assert!(restored.state.gone.is_none(), "{loaded}");
        assert!(!report.stopped);
        assert_eq!(restored.cert().hash(), renewed.hash());
        assert_eq!(certificates_taken(&report.events), 1);
        assert!(!restored.restore_key_open());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
    }
}

#[tokio::test]
async fn test_restore_finds_its_certificate_behind_its_cursor() {
    // The backup was made after the app read its renewal's `cert.put` and before the own
    // `identity.json` listed it: only the feed up to the backup's cursor holds it, so the
    // look goes on from the feed's start once it met the end, one page a call at worst.
    for budget_ms in [None, Some(0)] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let me = wallet.app_id();
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        wallet.receive(None).await.unwrap();
        let backup = wallet.backup().await.unwrap();
        assert_eq!(backup.cert, *earlier.signed());
        s.w.note(me, "after the backup");
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

        let mut restored = restored_by_items(&s, &backup).await;
        let start = restored.cursor();
        if let Some(budget_ms) = budget_ms {
            restored.config.call_budget_ms = budget_ms;
        }
        let mut looks = 0;
        while restored.restore_key_open() {
            assert_eq!(restored.cursor(), start);
            let _ = restored.receive(None).await;
            looks += 1;
            assert!(looks < 40, "the look never ends");
        }
        assert_eq!(looks == 1, budget_ms.is_none());
        assert_eq!(restored.cert().hash(), renewed.hash());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
    }
}

#[tokio::test]
async fn test_app_refused_for_a_renewal_not_published_yet_is_not_gone() {
    // The signer delivers a renewal to the service before it publishes it, and a record the
    // app kept under the earlier certificate goes before its feed: the refusal isn't final
    // while the service's own document lists the renewal (Dispatch wire 3.8, 7.2).
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    wallet.receive(None).await.unwrap();
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 0,
    });
    let mut member = serde_json::Map::new();
    member.insert("v".into(), serde_json::json!(1));
    let _ = wallet
        .set_protocol_member("sample", Some(member), None)
        .await;
    assert!(wallet.state.pending_record.is_some());
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let published = s.w.homeserver.identity_doc(&s.w.alice.public()).unwrap();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.homeserver.publish(&published).unwrap();
    // The refusal; then the feed, the record waiting for its certificate; then the renewal.
    assert!(wallet.receive(None).await.is_err());
    assert!(wallet.state.gone.is_none());
    for _ in 0..2 {
        assert!(!wallet.receive(None).await.unwrap().stopped);
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert!(wallet.state.pending_record.is_none());
}

#[tokio::test]
async fn test_restore_delivers_the_record_its_backup_owed_as_it_is() {
    // The backup holds the listed certificate and its record: the restore sends that very
    // record, again after a lost request, and tells no certificate taken.
    let s = Setup::new();
    let (backup, _, renewed) = backed_up_before_a_reduction(&s).await;
    let mut wallet = restored_by_items(&s, &backup).await;
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(wallet.receive(None).await.is_err());
    let backup = wallet.backup().await.unwrap();
    assert_eq!(backup.cert, *renewed.signed());
    drop(wallet);

    let mut restored = restored_by_items(&s, &backup).await;
    let me = restored.app_id();
    s.w.clock.advance_ms(1_000);
    s.w.dispatch.fail_next(crate::testing::Fault::Unreachable {
        path: "ops".into(),
        after: 1,
    });
    assert!(restored.receive(None).await.is_err());
    s.w.clock.advance_ms(1_000);
    let mut events = restored.receive(None).await.unwrap().events;
    events.extend(restored.take_events());
    assert_eq!(certificates_taken(&events), 0, "{events:?}");
    assert_eq!(s.w.dispatch.app(&me).record, Some(backup.record));
    assert!(!restored.restore_key_open());
}

#[tokio::test]
async fn test_restore_keeps_its_unanswered_key_when_a_reduction_cut_it_off() {
    // The service took the restore's key 1 and its answer was lost; a sender sealed to it,
    // and then a reduction cut it off. The app comes back once the service dropped the
    // answer, or the batch altogether (Dispatch wire 6.4 step 5): the refusal then names no
    // number, or 1 as the highest one registered. Either way the app registers above it, and
    // keeps key 1 until the read passes that registration.
    for batch_dropped in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        let backup = wallet.backup().await.unwrap();
        let me = wallet.app_id();
        let mut restored = restored_by_items(&s, &backup).await;
        s.w.dispatch
            .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
        assert!(restored.receive_and_look_up(None).await.is_err());
        let own = restored.state.receive_keys[&1].key.kid;
        s.w.note(me, "to the restore's first key");
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
        if batch_dropped {
            s.w.dispatch.lock().batches.clear();
        } else {
            s.w.clock
                .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
            assert!(restored.receive_and_look_up(None).await.is_err());
        }

        let mut more = restored.receive_and_look_up(None).await.unwrap().more;
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2), "{batch_dropped}");
        assert_eq!(restored.state.receive_keys[&1].key.kid, own);
        while more {
            let report = restored.receive_and_look_up(None).await.unwrap();
            let unopened = |event: &AppEvent| matches!(event, AppEvent::Unopenable { .. });
            assert!(!report.events.iter().any(unopened));
            more = report.more;
        }
        assert_eq!(restored.receive_key_numbers(), [2]);
        assert_eq!(restored.pause(), None);
    }
}

#[tokio::test]
async fn test_restore_of_a_key_never_sent_still_rotates_after_a_reduction() {
    // The backup holds key 1, which never reached the service, and a reduction cut key 0 off:
    // the refusal of key 2 only says that 0 was the highest number, which doesn't prove
    // anything of key 2. That the service then registers key 1 does.
    for multi_device in [false, true] {
        let s = Setup::new();
        let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
        wallet.set_multi_device(multi_device).await.unwrap();
        let me = wallet.app_id();
        wallet.new_key(1).await.unwrap();
        let backup = wallet.backup().await.unwrap();
        s.w.clock.advance_ms(1_000);
        let earlier = wallet.cert().clone();
        let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
        let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
        s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));

        let mut restored = restored_by_items(&s, &backup).await;
        restored.receive(None).await.unwrap();
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(1));
        assert_eq!(restored.receive_key_numbers().last(), Some(&1));
        assert!(restored.rotate().await.unwrap());
        assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2));
    }
}

#[tokio::test]
async fn test_rotation_answered_too_late_goes_above_a_key_cut_off() {
    // A rotation's answer was lost, a reduction cut its key off, and the app comes back once
    // the service dropped the answer: no key is current, and no refusal names a number.
    let s = Setup::new();
    let mut wallet = join_scoped(&s, "wallet", &["sample-a", "sample-c"]).await;
    let me = wallet.app_id();
    s.w.dispatch
        .fail_next(crate::testing::Fault::LoseAnswer { path: "ops".into() });
    assert!(wallet.rotate().await.is_err());
    s.w.clock.advance_ms(1_000);
    let earlier = wallet.cert().clone();
    let renewed = renewed_cert(&s, "wallet", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|body| list_renewal(body, &earlier, &renewed, Some(until)));
    s.w.clock
        .advance_ms(pubky_dispatch_core::ops::BATCH_PROOFS_MS);
    assert!(!wallet.rotate().await.unwrap());
    for _ in 0..2 {
        wallet.receive(None).await.unwrap();
    }
    assert_eq!(wallet.cert().hash(), renewed.hash());
    assert_eq!(s.w.dispatch.app(&me).receive_n, Some(2));
    assert_eq!(wallet.receive_key_numbers().last(), Some(&2));
}

#[tokio::test]
async fn test_rotate_before_first_read_after_restore_does_not_mark_key_checked() {
    // Calling `rotate()` on a fresh restore before the first `receive()` must not mark the
    // restore's key check done or allow record changes to overwrite a newer published app
    // record before the directory is read (Dispatch spec 12.4).
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let backup = wallet.backup().await.unwrap();

    // Publish a newer app record after the backup.
    let mut member = serde_json::Map::new();
    member.insert("v".into(), serde_json::json!(1));
    wallet
        .set_protocol_member("sample", Some(member), None)
        .await
        .unwrap();
    drop(wallet);

    // Restore from the older backup and rotate before the first read.
    let mut restored = App::restore(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        s.protocol.clone(),
        World::config(),
        &backup,
    )
    .await
    .unwrap();
    assert!(restored.rotate().await.unwrap());

    // The restore key check is still pending, so record changes stay refused until receive().
    let state = restored.state.restore.as_ref().expect("restore state");
    assert!(
        !state.key_checked,
        "rotate() before first read must not set key_checked"
    );
    assert!(!state.key_open && !state.key_current);

    let mut second_member = serde_json::Map::new();
    second_member.insert("v".into(), serde_json::json!(2));
    assert!(matches!(
        restored
            .set_protocol_member("sample", Some(second_member.clone()), None)
            .await
            .unwrap_err(),
        AppError::Refused(Refusal::NotNow(_))
    ));

    // After the first read, the directory is checked and the newer published app record was
    // read; the restore's own key was registered already, so no other one is. The entry shows
    // that key, which says nothing of the backup's.
    restored.receive(None).await.unwrap();
    let state = restored.state.restore.as_ref().expect("restore state");
    assert!(state.key_checked && !state.key_current);
    assert_eq!(restored.receive_key_numbers().last(), Some(&1));
    let listed_record =
        pubky_dispatch_core::records::AppRecord::verify(restored.record(), &s.w.alice.public())
            .unwrap();
    let listed = listed_record
        .body()
        .protocol("sample")
        .and_then(|m| m.get("v"))
        .and_then(|v| v.as_i64());
    assert_eq!(listed, Some(1));
}

#[tokio::test]
async fn test_delete_forbidden_refuses_authorized_delete_without_alarm_and_keeps_held_copy() {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, mut creator, reader, target) = Box::pin(delete_scoped_record()).await;
    let key = reader.record_key(&target).unwrap();
    assert_eq!(
        reader.collection_id(&target.collection.name),
        target
            .collection
            .id(&reader.identity(), reader.naming_key())
    );
    // The reader's protocol forbids deleting this collection; the creator simulates an
    // out-of-band writer holding the delete scope, whose delete the service accepts per
    // Dispatch spec 10.3.
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(true, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
    // Local delete is refused up front with Usage.
    assert!(matches!(
        guarded.delete_record(&target, vec![]).await.unwrap_err(),
        AppError::Refused(Refusal::Usage(_))
    ));
    // An authorized delete (writer holds the delete scope) is valid at the Dispatch, so
    // the reader refuses it under the protocol's rule without raising the rollback alarm,
    // keeps its held copy, flags the writer, and follows the refused write's version.
    let (_, raw_delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    let _delete_op =
        s.w.dispatch
            .app_op(&app_keys("creator"), raw_delete)
            .unwrap();
    let read = guarded.read_record_fresh(&target).await.unwrap();
    assert!(matches!(
        read,
        RecordRead::Kept {
            reason: KeptReason::Refused,
            ..
        }
    ));
    assert_eq!(guarded.alarm(), None);
    assert_eq!(guarded.flagged_writes().await.unwrap().len(), 1);
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
    // Following the refused delete's version lets the reader write a successor over the
    // service's kept delete without looping on 409 conflict.
    guarded
        .put_record(&target, &value(&["original", "next"]), vec![])
        .await
        .unwrap();
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original", "next"]
    );
}

/// An app that was away for more than 30 days, until the Dispatch let go of that part of its
/// feed, finds what the records became meanwhile by a listing (Dispatch spec 8.3).
#[tokio::test]
async fn test_records_written_in_a_dropped_part_of_the_feed_are_listed() {
    for reads_lists in [true, false] {
        let s = Setup::new();
        s.w.dispatch.set_retention(Some(crate::testing::Retention {
            checkpoint_behind: 1,
            at_head: true,
            ..Default::default()
        }));
        let permissions: Vec<_> = ALL_PERMISSIONS
            .into_iter()
            .filter(|permission| reads_lists || *permission != Permission::ListsRead)
            .collect();
        let mut writer = s.join("writer").await;
        let mut reader = s.join_with("reader", &permissions).await;
        let [changed, new, deleted] = ["changed", "new", "deleted"].map(|name| s.target(name));
        for target in [&changed, &deleted] {
            writer
                .put_record(target, &value(&["a"]), vec![])
                .await
                .unwrap();
        }
        reader.receive(None).await.unwrap();
        writer.receive(None).await.unwrap();
        let mut last = 0;
        for target in [&changed, &new] {
            let written = writer
                .put_record(target, &value(&["a", "b"]), vec![])
                .await
                .unwrap();
            last = written.version.version;
        }
        writer.delete_record(&deleted, vec![]).await.unwrap();
        for _ in 0..2 {
            s.w.clock.advance_ms(31 * DAY_MS);
            writer.receive(None).await.unwrap();
            writer
                .put_record(&s.target("later"), &value(&["c"]), vec![])
                .await
                .unwrap();
        }
        let (_, dropped) = s.w.dispatch.retained();
        assert!(last <= dropped, "the feed still has them");
        for _ in 0..3 {
            reader.receive(None).await.unwrap();
        }
        assert!(reader.chain_gap());
        for target in [&changed, &new, &deleted, &s.target("later")] {
            let key = writer.record_key(target).unwrap();
            let there = writer.shared_record(&key).await.unwrap().unwrap();
            let here = reader.shared_record(&key).await.unwrap().unwrap();
            assert_eq!(
                (here.version, here.content),
                (there.version, there.content),
                "{reads_lists}"
            );
        }
    }
}

#[tokio::test]
async fn test_delete_forbidden_alarms_only_on_proved_delete_without_delete_scope() {
    Box::pin(alarms_only_on_proved_delete_without_delete_scope(false)).await;
}

#[tokio::test]
async fn test_moved_record_alarms_only_on_proved_delete_without_delete_scope() {
    Box::pin(alarms_only_on_proved_delete_without_delete_scope(true)).await;
}

/// In a collection whose deletes the protocol forbids, or one whose finished records move to
/// history files (`history`).
async fn alarms_only_on_proved_delete_without_delete_scope(history: bool) {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, _creator, reader, target) = Box::pin(delete_scoped_record()).await;
    let key = reader.record_key(&target).unwrap();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(!history, SeqCst);
    reader_protocol.has_history.store(history, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();
    // Build a delete signed by `reader`, which holds the write scope (`sample-a`) but not
    // the collection's `delete_scope` (`sample-delete`).
    let held = guarded.shared_record(&key).await.unwrap().unwrap();
    let collection_id = guarded.collection_id(&target.collection.name);
    let blinded_key = guarded
        .naming_key()
        .record_blind(&collection_id, &target.natural_key);
    let value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &key,
        b"",
    )
    .unwrap();
    let put = pubky_dispatch_core::ops::RecordPut {
        key,
        collection: collection_id,
        policy: target.collection.policy.clone(),
        expected_version: held.version,
        value_sealed,
        id_inputs: pubky_dispatch_core::ops::IdInputs { blinded_key },
    };
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("phone"),
                Some(reader.app_id()),
                OpKind::RecordPut(put.clone()),
            )
            .unwrap();
    // First serve the unauthorized delete without a proof on the record view: no rollback
    // alarm, and the held copy stays intact.
    let (chained_op, item_hash) = s
        .w
        .dispatch
        .lock()
        .items
        .iter()
        .find_map(|stored| match stored {
            crate::testing::Item::Chain {
                seq: at,
                item,
                stub,
                ..
            } if *at == seq => {
                let env = pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap();
                Some((item.clone(), env.item_hash))
            }
            _ => None,
        })
        .unwrap();
    let reader_cert =
        s.w.dispatch
            .lock()
            .apps
            .get(&reader.app_id())
            .unwrap()
            .cert
            .clone();
    {
        let mut dispatch = s.w.dispatch.lock();
        let stored = dispatch.shared.records.get_mut(&key).unwrap();
        stored.op = chained_op;
        stored.cert = reader_cert.map(|c| c.signed().clone());
        stored.writer = reader.app_id();
        stored.seq = seq;
        stored.state.version = RecordVersion {
            generation: 1,
            version: seq,
        };
        stored.revision = pubky_dispatch_core::shared::ApplicationRef {
            generation: 1,
            seq,
            item_hash,
        };
        stored.proof = None;
    }
    let unproved = guarded.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            unproved,
            RecordRead::Kept {
                reason: KeptReason::Refused,
                ..
            }
        ),
        "{unproved:?}"
    );
    assert_eq!(guarded.alarm(), None);
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
    // Now deliver the same unauthorized delete with its verified chain stub: the service
    // proved a delete without the required scopes, raising the rollback alarm while
    // keeping the last verified copy intact.
    let alarmed = read_chained_record(&s, &mut guarded, seq).await;
    assert!(
        matches!(alarmed, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{alarmed:?}"
    );
    assert!(matches!(guarded.alarm(), Some(Alarm::Rollback { .. })));
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
}

#[tokio::test]
async fn test_delete_forbidden_alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope() {
    Box::pin(alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(false)).await;
}

#[tokio::test]
async fn test_moved_record_alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope() {
    Box::pin(alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(true)).await;
}

/// In a collection whose deletes the protocol forbids, or one whose finished records move to
/// history files (`history`).
async fn alarms_when_view_cert_is_closed_renewal_that_dropped_delete_scope(history: bool) {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, creator, _reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.record_key(&target).unwrap();
    let original_cert = creator.cert().clone();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(!history, SeqCst);
    reader_protocol.has_history.store(history, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();

    // Renew `creator` to drop the policy's `delete_scope` (`sample-c`) and close the
    // earlier certificate `original_cert`.
    s.w.clock.advance_ms(HOUR);
    let reduced_cert = renewed_cert(&s, "creator", &["sample-a"]);
    let until = s.w.clock.now_ms() + CLOCK_TOLERANCE_MS;
    s.w.next_doc(|b| list_renewal(b, &original_cert, &reduced_cert, Some(until)));
    // Update the directory record for `creator` to carry `reduced_cert` so the reader
    // holds all in-force certificates of `creator`.
    {
        let mut dispatch = s.w.dispatch.lock();
        if let Some(entry) = dispatch.apps.get_mut(&creator.app_id()) {
            entry.cert = Some(reduced_cert.clone());
            let record = pubky_dispatch_core::records::AppRecordBody::new(
                &reduced_cert,
                vec![],
                s.w.clock.now_ms(),
            );
            entry.record = Some(
                pubky_dispatch_core::records::AppRecord::sign(&app_keys("creator"), record)
                    .unwrap()
                    .signed()
                    .clone(),
            );
        }
    }
    guarded.refresh_identity().await.unwrap();
    guarded.refresh_own_apps().await.unwrap();
    assert!(matches!(
        guarded
            .state
            .own_doc
            .standing(&creator.app_id(), &original_cert.hash()),
        pubky_dispatch_core::records::Standing::RenewedClosed { until: u } if u == until
    ));

    // Advance past the closed renewal's cutoff, then have a misbehaving service accept and
    // prove a delete from `creator` while serving the closed `original_cert` (which still
    // held `sample-c`) on the record view.
    s.w.clock.advance_ms(CLOCK_TOLERANCE_MS + 1_000);
    let held = guarded.shared_record(&key).await.unwrap().unwrap();
    let collection_id = guarded.collection_id(&target.collection.name);
    let blinded_key = guarded
        .naming_key()
        .record_blind(&collection_id, &target.natural_key);
    let value_sealed = pubky_dispatch_core::sealed::SealedValue::seal(
        &s.w.alice.scope_key(1, "sample-a"),
        &s.w.alice.public(),
        1,
        "sample-a",
        &key,
        b"",
    )
    .unwrap();
    let put = pubky_dispatch_core::ops::RecordPut {
        key,
        collection: collection_id,
        policy: target.collection.policy.clone(),
        expected_version: held.version,
        value_sealed,
        id_inputs: pubky_dispatch_core::ops::IdInputs { blinded_key },
    };
    let seq =
        s.w.dispatch
            .chain_unchecked(
                &app_keys("creator"),
                Some(creator.app_id()),
                OpKind::RecordPut(put),
            )
            .unwrap();
    let (chained_op, stub, item_hash) = s
        .w
        .dispatch
        .lock()
        .items
        .iter()
        .find_map(|stored| match stored {
            crate::testing::Item::Chain {
                seq: at,
                item,
                stub,
                ..
            } if *at == seq => {
                let env = pubky_dispatch_core::chain::ChainEnvelope::parse(&stub.envelope).unwrap();
                Some((item.clone(), stub.clone(), env.item_hash))
            }
            _ => None,
        })
        .unwrap();
    {
        let mut dispatch = s.w.dispatch.lock();
        let version = RecordVersion {
            generation: 1,
            version: seq,
        };
        let revision = pubky_dispatch_core::shared::ApplicationRef {
            generation: 1,
            seq,
            item_hash,
        };
        let proof = pubky_dispatch_core::chain::TransitionProof::sign(
            &dispatch.service,
            &s.w.alice.public(),
            pubky_dispatch_core::chain::ProofBody::new(
                stub,
                pubky_dispatch_core::enc::b64(&key),
                &pubky_dispatch_core::chain::ProofState::Record {
                    version,
                    deleted: true,
                    revision,
                },
            ),
        )
        .unwrap();
        let stored = dispatch.shared.records.get_mut(&key).unwrap();
        stored.op = chained_op;
        stored.cert = Some(original_cert.signed().clone());
        stored.writer = creator.app_id();
        stored.seq = seq;
        stored.state.version = version;
        stored.revision = revision;
        stored.proof = Some(proof.signed().clone());
    }

    // The service proved a delete after the renewal closed while attaching the closed
    // earlier cert: this must raise the spec 10.3 rollback alarm, not blame the writer.
    let alarmed = guarded.read_record_fresh(&target).await;
    assert!(
        matches!(
            &alarmed,
            Err(AppError::Alarm(Alarm::Rollback { reason }))
                if reason.contains("proved delete without the required scopes")
        ),
        "{alarmed:?}"
    );
    assert!(matches!(guarded.alarm(), Some(Alarm::Rollback { .. })));
    assert!(guarded.flagged_writes().await.unwrap().is_empty());
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
}

#[tokio::test]
async fn test_delete_forbidden_does_not_alarm_on_removed_writers_pre_removal_delete() {
    use std::sync::atomic::Ordering::SeqCst;

    let (s, mut creator, _reader, target) = Box::pin(delete_scoped_record()).await;
    let key = creator.record_key(&target).unwrap();
    let creator_id = creator.app_id();
    let creator_cert = creator.cert().clone();
    let reader_protocol = Arc::new(ItemsProtocol::default());
    *reader_protocol.collections.lock().unwrap() = Some(vec![target.collection.clone()]);
    reader_protocol.forbids_deletes.store(true, SeqCst);
    let mut guarded = App::join(
        s.env_on(Arc::new(MemoryStore::new()) as Arc<dyn StateStore>),
        reader_protocol,
        World::config(),
        s.w.approve(&app_keys("guarded"), &["sample-a"]),
    )
    .await
    .unwrap();
    guarded.receive(None).await.unwrap();

    // `creator` legitimately deletes the record while listed and holding `sample-c`.
    s.w.clock.advance_ms(HOUR);
    let delete_time = s.w.clock.now_ms();
    let (_, raw_delete) = creator.record_op(&target, None, vec![]).await.unwrap();
    s.w.dispatch
        .app_op(&app_keys("creator"), raw_delete)
        .unwrap();

    // Later `creator` is removed with a backdated `distrust_from` earlier than the delete.
    s.w.clock.advance_ms(HOUR);
    let distrust_from = delete_time - 1_000;
    s.w.next_doc(|b| {
        b.apps.retain(|a| a.app_id != creator_id);
        b.removed.push(pubky_dispatch_core::records::RemovedApp {
            app_id: creator_id,
            distrust_from,
        });
    });
    guarded.refresh_identity().await.unwrap();
    assert!(matches!(
        guarded
            .state
            .own_doc
            .standing(&creator_id, &creator_cert.hash()),
        pubky_dispatch_core::records::Standing::Removed {
            distrust_from: d,
            until: None,
        } if d == distrust_from
    ));

    // Reading the proved pre-removal delete must refuse it without raising a rollback alarm.
    let read = guarded.read_record_fresh(&target).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                reason: KeptReason::Refused,
                ..
            }
        ),
        "{read:?}"
    );
    assert_eq!(guarded.alarm(), None);
    let flagged = guarded.flagged_writes().await.unwrap();
    assert_eq!(flagged.len(), 1);
    assert!(
        flagged[0].reason.contains("after distrust_from"),
        "{flagged:?}"
    );
    assert_eq!(
        ids(guarded
            .shared_record(&key)
            .await
            .unwrap()
            .unwrap()
            .content
            .value()),
        ["original"]
    );
}

/// The position of the signed head an answer was verified at, as the scripted Dispatch's
/// chain tip gives it (Dispatch wire 6.7).
fn tip_position(s: &Setup) -> crate::app::FeedPosition {
    crate::app::FeedPosition {
        generation: s.w.dispatch.generation(),
        seq: s.w.dispatch.tip_seq(),
    }
}

/// `allow_list_with_head` gives the position of the head its answer was verified at, not
/// the app's cursor: it moves with the head, and two reads compare in feed order (Dispatch
/// wire 6.7, 7.4.6; Dispatch spec 8.3).
#[tokio::test]
async fn test_admission_allow_list_with_head_gives_the_answers_head() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.keep_peer(&[21; 32]).await.unwrap();
    let (_, first) = app.allow_list_with_head().await.unwrap();
    let first = first.unwrap();
    assert_eq!(first, tip_position(&s));
    app.deny(&[22; 32]).await.unwrap();
    let (list, second) = app.allow_list_with_head().await.unwrap();
    let second = second.unwrap();
    assert_eq!(list.deny, vec![[22; 32]]);
    assert_eq!(second, tip_position(&s));
    assert!(second.seq > first.seq);
    // The app's own writes don't move its cursor: the position is the answer's head.
    assert!(app.cursor().seq < second.seq);
    assert_eq!(
        app.received_order(first, second),
        Some(std::cmp::Ordering::Less)
    );
    // `allow_list` reads the same lists.
    assert_eq!(app.allow_list().await.unwrap(), list);
}

/// An answer verified at an earlier head gives that head's position, which compares
/// before a later read's; an answer without a head gives none (Dispatch wire 6.7, 7.1).
#[tokio::test]
async fn test_admission_allow_list_with_head_earlier_head_compares_before() {
    let s = Setup::new();
    let mut app = s.join("wallet").await;
    app.keep_peer(&[21; 32]).await.unwrap();
    let earlier = tip_position(&s);
    app.deny(&[22; 32]).await.unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/allow".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (_, old) = app.allow_list_with_head().await.unwrap();
    assert_eq!(old, Some(earlier));
    let (_, now) = app.allow_list_with_head().await.unwrap();
    let now = now.unwrap();
    assert_eq!(now, tip_position(&s));
    assert_eq!(
        app.received_order(earlier, now),
        Some(std::cmp::Ordering::Less)
    );
    s.w.dispatch.fail_next(Fault::Head {
        path: "/allow".into(),
        at: None,
        forked: false,
    });
    let (_, none) = app.allow_list_with_head().await.unwrap();
    assert_eq!(none, None);
    // Without lists.read: refused before anything is sent.
    let mut plain = s.join_with("phone", &[Permission::ReplyAdd]).await;
    let error = plain.allow_list_with_head().await.unwrap_err();
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
}

/// A fresh record read gives the position of the head it was verified at, not the app's
/// cursor; a read verified at an earlier head compares before a later one (Dispatch wire
/// 6.7, 7.4.9; Dispatch spec 8.3).
#[tokio::test]
async fn test_records_read_fresh_with_head_gives_the_answers_head() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    wallet
        .put_record(&s.target("n2"), &value(&["b"]), vec![])
        .await
        .unwrap();
    let earlier = tip_position(&s);
    phone.receive(None).await.unwrap();
    // A later write elsewhere moves the head past the phone's cursor.
    wallet
        .put_record(&s.target("n3"), &value(&["c"]), vec![])
        .await
        .unwrap();
    // Verified at the head the phone last read, before the later write: that head's
    // position.
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (read, old) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(matches!(read, RecordRead::Fresh(_)), "{read:?}");
    let old = old.unwrap();
    assert_eq!(old, earlier);
    let (read, now) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(matches!(read, RecordRead::Fresh(_)), "{read:?}");
    let now = now.unwrap();
    assert_eq!(now, tip_position(&s));
    assert!(now.seq > old.seq);
    assert!(phone.cursor().seq < now.seq);
    assert_eq!(
        phone.received_order(old, now),
        Some(std::cmp::Ordering::Less)
    );
    // `read_record_fresh` reads the same record.
    assert_eq!(phone.read_record_fresh(&target).await.unwrap(), read);
}

/// A `404` gives the position of its own head, for a key the app never held a record at: one
/// verified at an earlier head compares before a later one (Dispatch wire 6.7, 7.4.9;
/// Dispatch spec 8.3).
#[tokio::test]
async fn test_records_read_fresh_with_head_absent_record_gives_the_answers_head() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let absent = s.target("absent");
    let earlier = tip_position(&s);
    wallet
        .put_record(&s.target("n1"), &value(&["a"]), vec![])
        .await
        .unwrap();
    let not_found = RecordRead::Kept {
        record: None,
        reason: KeptReason::NotFound,
    };
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(earlier.seq),
        forked: false,
    });
    let (read, old) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(read, not_found);
    assert_eq!(old, Some(earlier));
    let (read, now) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(read, not_found);
    assert_eq!(now, Some(tip_position(&s)));
    assert!(phone.cursor().seq < tip_position(&s).seq);
    assert_eq!(
        phone.received_order(old.unwrap(), now.unwrap()),
        Some(std::cmp::Ordering::Less)
    );
}

/// A `404` whose head contradicts one seen before at the same `seq` is the Dispatch's fork
/// at once, though the stubs haven't reached either (Dispatch wire 6.7).
#[tokio::test]
async fn test_records_read_fresh_with_head_forked_absence_at_the_newest_head_alarms() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let absent = s.target("absent");
    wallet
        .put_record(&s.target("n1"), &value(&["a"]), vec![])
        .await
        .unwrap();
    let (_, head) = phone.read_record_fresh_with_head(&absent).await.unwrap();
    assert_eq!(head, Some(tip_position(&s)));
    assert!(phone.cursor().seq < tip_position(&s).seq);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(tip_position(&s).seq),
        forked: true,
    });
    let read = phone.read_record_fresh_with_head(&absent).await;
    assert!(
        matches!(read, Err(AppError::Alarm(Alarm::Rollback { .. }))),
        "{read:?}"
    );
}

/// A forked head of a `404` between the verified chain and the newest head seen is kept with
/// the read: the app that loads again finds the fork when the stubs reach it (Dispatch wire
/// 6.7; Dispatch spec 10.1).
#[tokio::test]
async fn test_records_read_fresh_with_head_forked_absence_before_the_newest_head_survives_a_load() {
    for forked in [false, true] {
        let s = Setup::new();
        let mut wallet = s.join("wallet").await;
        let mut phone = s.join("phone").await;
        let absent = s.target("absent");
        for name in ["n1", "n2"] {
            wallet
                .put_record(&s.target(name), &value(&["a"]), vec![])
                .await
                .unwrap();
        }
        phone.read_record_fresh_with_head(&absent).await.unwrap();
        let between = tip_position(&s).seq - 1;
        assert!(phone.cursor().seq < between);
        s.w.dispatch.fail_next(Fault::Head {
            path: "/records/".into(),
            at: Some(between),
            forked,
        });
        phone.read_record_fresh_with_head(&absent).await.unwrap();
        let id = phone.app_id();
        drop(phone);
        let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), id)
            .await
            .unwrap();
        let received = phone.receive(None).await;
        assert_eq!(phone.alarm().is_some(), forked, "{received:?}");
    }
}

/// A `404` at a head before the write the app holds says nothing of the record now, so it
/// gives no position; one that covers that write gives its own, beside the copy the app
/// keeps (Dispatch spec 10.3, 10.3.1 "Absence").
#[tokio::test]
async fn test_records_read_fresh_with_head_absence_before_the_held_write_gives_no_position() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    let before = tip_position(&s);
    wallet
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&target).unwrap();
    let held = phone.shared_record(&key).await.unwrap().unwrap();
    s.w.dispatch.drop_record(&key).unwrap();
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(before.seq),
        forked: false,
    });
    assert_eq!(
        phone.read_record_fresh_with_head(&target).await.unwrap(),
        (
            RecordRead::Kept {
                record: Some(held),
                reason: KeptReason::Inconclusive
            },
            None
        )
    );
    let (read, head) = phone.read_record_fresh_with_head(&target).await.unwrap();
    assert!(
        matches!(
            read,
            RecordRead::Kept {
                record: Some(_),
                reason: KeptReason::NotFound
            }
        ),
        "{read:?}"
    );
    assert_eq!(head, Some(tip_position(&s)));
}

/// Of the reads that keep the earlier copy, only the one that finds no record gives a
/// position: with every other reason no answer read now confirmed the copy or the absence.
#[tokio::test]
async fn test_records_read_fresh_with_head_kept_read_gives_a_position_only_when_not_found() {
    let (s, mut wallet, mut phone, target, _, older) = Box::pin(older_write_held()).await;
    let another = wallet
        .put_record(&s.target("n2"), &value(&["c"]), vec![])
        .await
        .unwrap();
    let another = raw_view(&wallet, &another.key).await;
    let mut limited = join_scoped(&s, "tablet", &["sample-b"]).await;
    let kept = |(read, head): (RecordRead, Option<crate::app::FeedPosition>)| match read {
        RecordRead::Kept { reason, .. } => (reason, head),
        fresh => panic!("not kept: {fresh:?}"),
    };
    let error = |code, current| Fault::Error {
        path: "/records/".into(),
        code,
        current,
    };

    show_older(&s, &phone, &target, older.clone(), true);
    s.w.dispatch.fail_next(Fault::Head {
        path: "/records/".into(),
        at: Some(older.seq),
        forked: false,
    });
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert!(matches!(reason, KeptReason::Overtaken { .. }), "{reason:?}");
    assert_eq!(head, None);

    show_older(&s, &phone, &target, older, false);
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert!(matches!(reason, KeptReason::Older(_)), "{reason:?}");
    assert_eq!(head, None);

    s.w.dispatch.fail_next(Fault::Replace {
        path: "/records/".into(),
        member: "op".into(),
        value: another["op"].clone(),
    });
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!((reason, head), (KeptReason::Refused, None));

    s.w.dispatch
        .fail_next(error(ErrorCode::BadRequest, Value::Null));
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    let code = ErrorCode::BadRequest;
    assert_eq!((reason, head), (KeptReason::DispatchRefused { code }, None));

    // No answer, a `503`, a `404` for an identity the Dispatch doesn't host, and a `404`
    // without a head.
    for fault in [
        Fault::Unreachable {
            path: "/records/".into(),
            after: 0,
        },
        error(ErrorCode::Unavailable, Value::Null),
        error(
            ErrorCode::NotFound,
            pubky_dispatch_core::http::not_hosted_current(),
        ),
        Fault::Head {
            path: "/records/".into(),
            at: None,
            forked: false,
        },
    ] {
        if matches!(fault, Fault::Head { .. }) {
            let key = phone.record_key(&target).unwrap();
            s.w.dispatch.drop_record(&key).unwrap();
        }
        s.w.dispatch.fail_next(fault);
        let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
        assert!(matches!(reason, KeptReason::Unreachable(_)), "{reason:?}");
        assert_eq!(head, None);
    }

    // The same `404`: to an app without the record's read scope, and to one with it.
    let (reason, head) = kept(limited.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!((reason, head), (KeptReason::Inconclusive, None));
    let (reason, head) = kept(phone.read_record_fresh_with_head(&target).await.unwrap());
    assert_eq!(
        (reason, head),
        (KeptReason::NotFound, Some(tip_position(&s)))
    );
}
