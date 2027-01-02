//! Restores stopped at each point before the version naming the install has won, under each
//! condition, then resumed: one table of end states (Dispatch spec 4.3, 12.8; Dispatch wire
//! 3.13). Each cell builds its own world; the expected end states are kept below, and a cell
//! that can't be built is listed with the reason.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::common::*;
use pubky_dispatch_client::store::{
    Fault as StoreFault, FaultStore, KeyValue, MemoryStore, StateStore,
};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault as DispatchFault};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::ops::OpKind;
use pubky_dispatch_core::records::{
    AppCert, AppCertBody, IDENTITY_PATH, IdentityBody, IdentityDoc, Limits, RemovedApp,
    RenewedCert, SIGNER_BACKUP_PATH, SignerBackup, SignerRecords, StoredPart,
};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{Alert, KeyRecoveryConfirmed, Signer, SignerError, SignerStatus};
use tokio::sync::OnceCell;

/// How the install was restored.
#[derive(Clone, Copy, Debug)]
enum Kind {
    /// A new store, from another install's backup at the Dispatch's version.
    Fresh,
    /// In place, from the install's own backup at the Dispatch's version.
    Own,
    /// In place, from another install's newer backup, which the Dispatch holds.
    Other,
    /// In place, from a newer backup of another copy of this install, under the same signer
    /// ID, which the Dispatch holds: the records are behind.
    Behind,
    /// In place, from the install's own backup at a version it signed that the Dispatch
    /// doesn't hold: the restore replays it first.
    OwnAhead,
    /// In place, from the install's own backup at the Dispatch's version, taken over a
    /// recovery with the key alone pending on the store, its enrollment answer lost.
    RecoveryOwn,
    /// A new store, from that backup, taken over such a recovery pending on that store.
    RecoveryFresh,
}

/// Where the restore stopped.
#[derive(Clone, Copy, Debug)]
enum Stop {
    /// After its first commit: the version naming the install is owed.
    Owed,
    /// That version signed and committed, not sent yet, and its backup owed.
    Signed,
    /// That version signed, its delivery not answered.
    Pending,
    /// That version taken by the Dispatch, its answer lost.
    Lost,
    /// That version refused by the Dispatch for good (`400`).
    Refused,
    /// That version answered `409 stale_identity` with a copy that doesn't verify.
    Unverified,
}

/// What holds when the call is made.
#[derive(Clone, Copy, Debug)]
enum Cond {
    None,
    /// Another body at the newest version on the Homeserver, seen: a held alarm.
    Alarm,
    /// The Dispatch's copy unconfirmed, with no alarm held.
    Unconfirmed,
    ServiceDown,
    HomeserverDown,
    /// Another install's backup and version, newer, seen: managed by it.
    Managed,
    /// A pending revocation of the first app: in the records (in place) or in a backup at the
    /// same version (a new store).
    Revocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Call {
    Resume,
    RunDue,
    CompleteRemovals,
    SetRecordMaxAge,
    DeclareProviderLoss,
    CloseAccount,
    ServeFullBundles,
}

const OTHER: [u8; 16] = [7; 16];
const TAKER: [u8; 16] = [9; 16];

fn app(seed: u8) -> App {
    App::with_keys(
        AppKeys::from_secrets([seed; 32], [seed + 1; 32]),
        &["notes", "notes_sync"],
        None,
        [seed + 6; 32],
    )
}

/// The backup of `doc` after `prev`, listing `apps`' certificates and revoking `revoked`.
fn backup(
    world: &World,
    doc: &IdentityDoc,
    prev: Option<[u8; 32]>,
    apps: &[&App],
    revoked: &[[u8; 16]],
) -> Vec<u8> {
    let certs: Vec<_> = apps
        .iter()
        .map(|app| world.dispatch.app(&app.keys.app_id_bytes()).cert.unwrap())
        .collect();
    let records = SignerRecords::new(
        IdentityKey::from_secret(SECRET),
        doc.clone(),
        world.backup().account_created(),
        revoked,
        &certs,
        Limits::default(),
        &[],
        prev,
    )
    .unwrap();
    serde_json::to_vec(&SignerBackup::seal(&world.key, &records).unwrap()).unwrap()
}

/// The removed app `i` that fills a version up to the size edge.
fn filler(i: usize) -> RemovedApp {
    RemovedApp {
        app_id: (0xf0_u128 << 120 | i as u128).to_be_bytes(),
        distrust_from: START_MS,
    }
}

/// What fills `held`'s next version up to the size edge: how many removed apps, and the
/// digits of a record age limit and of a connect request limit (`0`: left as it is). Found
/// once: every cell's version restored has the same length.
static EDGE: std::sync::OnceLock<(usize, u32, u32)> = std::sync::OnceLock::new();

/// The next version after `held`, by the same install, whose own delivery fits `PUT
/// /identity`'s cap while the version after it, priced as wire 3.3 prices it, doesn't.
fn at_the_edge(world: &World, held: &IdentityDoc) -> IdentityDoc {
    use pubky_dispatch_core::http::{IdentityDelivery, body_cap};
    let limit = body_cap("PUT", "/v1/id/identity").unwrap();
    let delivery = |body: &IdentityBody| {
        IdentityDelivery {
            identity: IdentityDoc::sign(&world.key, body.clone())
                .unwrap()
                .signed()
                .clone(),
            prev: Some(held.hash()),
        }
        .to_json()
        .len()
    };
    let priced = |body: &IdentityBody| {
        let mut priced = body.clone();
        priced.version = pubky_dispatch_core::json::MAX_INT;
        priced.data_epoch = pubky_dispatch_core::json::MAX_INT;
        delivery(&priced) + 16
    };
    let mut body = held.body().clone();
    body.version += 1;
    let edge = |&(fill, age, pending): &(usize, u32, u32)| {
        let mut edge = body.clone();
        edge.removed.extend((0..fill).map(filler));
        edge.record_max_age = (age > 0).then(|| 10_u64.pow(age) - 1);
        if pending > 0 {
            edge.policy.connect_requests.max_pending = 10_u64.pow(pending) - 1;
        }
        edge
    };
    let fits = |edge: &IdentityBody| delivery(edge) <= limit && priced(edge) > limit;
    if let Some(found) = EDGE.get().map(edge).filter(fits) {
        return IdentityDoc::sign(&world.key, found).unwrap();
    }
    let (mut fits_in, mut over) = (0, limit / 64);
    while over - fits_in > 1 {
        let mid = (fits_in + over) / 2;
        if delivery(&edge(&(mid, 0, 0))) <= limit {
            fits_in = mid;
        } else {
            over = mid;
        }
    }
    let fill = fits_in;
    let found = [fill, fill - 1]
        .into_iter()
        .flat_map(|fill| (0..=15_u32).map(move |age| (fill, age)))
        .flat_map(|(fill, age)| (0..=15_u32).map(move |pending| (fill, age, pending)))
        .find(|levers| fits(&edge(levers)))
        .unwrap();
    let _ = EDGE.set(found);
    IdentityDoc::sign(&world.key, edge(&found)).unwrap()
}

/// Base documents, backups, and pre-restored store snapshots at the size edge, computed once
/// and shared by both size-edge tests so none of the cells re-runs enrollment, edge search,
/// ~256 KiB backup sealing, or the initial restore commit.
struct EdgeDocs {
    source: [u8; 16],
    a_id: [u8; 16],
    a_keys: AppKeys,
    b_keys: AppKeys,
    a_record: SignedDoc,
    b_record: SignedDoc,
    v1: IdentityDoc,
    v2: IdentityDoc,
    v3: IdentityDoc,
    edge: IdentityDoc,
    edge_json: Vec<u8>,
    other_next: IdentityDoc,
    backup_edge: Vec<u8>,
    backup_edge_revoked: Vec<u8>,
    backup_own_ahead: Vec<u8>,
    backup_other: Vec<u8>,
}

impl EdgeDocs {
    async fn world(&self, extra_doc: Option<&IdentityDoc>, backup_bytes: &[u8]) -> World {
        let world = World::new();
        world.create_staged_account().await;
        world.dispatch.deliver_identity(&self.v1).unwrap();
        world.dispatch.deliver_identity(&self.v2).unwrap();
        world
            .dispatch
            .app_op(
                &self.a_keys,
                OpKind::AppPut {
                    record: self.a_record.clone(),
                },
            )
            .unwrap();
        world.dispatch.deliver_identity(&self.v3).unwrap();
        world
            .dispatch
            .app_op(
                &self.b_keys,
                OpKind::AppPut {
                    record: self.b_record.clone(),
                },
            )
            .unwrap();
        world.dispatch.deliver_identity(&self.edge).unwrap();
        if let Some(next) = extra_doc {
            world.dispatch.deliver_identity(next).unwrap();
        }
        world.homeserver.set(IDENTITY_PATH, self.edge_json.clone());
        world
            .homeserver
            .set(SIGNER_BACKUP_PATH, backup_bytes.to_vec());
        world
    }

    async fn in_place_snapshot(
        &self,
        base: &[KeyValue],
        ahead: Option<&IdentityDoc>,
        extra: Option<&IdentityDoc>,
        backup_bytes: &[u8],
    ) -> Vec<KeyValue> {
        let w = self.world(extra, backup_bytes).await;
        let mem = Arc::new(MemoryStore::new());
        replace(&w, &mem, base);
        hold_as_own(&w, &mem, &self.edge, Some(self.v3.hash()));
        if let Some(ahead) = ahead {
            let signed = change(&snapshot(&w, &mem), b"state", |state| {
                state["signed_through"] = ahead.version().into();
                state["signed_last"] = serde_json::to_value(ahead.hash()).unwrap();
            });
            replace(&w, &mem, &signed);
        }
        let faulty: Arc<dyn StateStore> =
            Arc::new(FaultStore::new(mem.clone(), StoreFault::StopAfter(1)));
        let mut stopping = Signer::open(w.env(faulty), w.keyring()).await.unwrap();
        stopping.restore(confirmed()).await.unwrap_err();
        snapshot(&w, &mem)
    }
}

struct EdgeFixture {
    docs: EdgeDocs,
    store_fresh: Vec<KeyValue>,
    store_own_none: Vec<KeyValue>,
    store_own_revocation: Vec<KeyValue>,
    store_own_ahead_none: Vec<KeyValue>,
    store_own_ahead_revocation: Vec<KeyValue>,
    store_other_none: Vec<KeyValue>,
    store_other_revocation: Vec<KeyValue>,
}

static EDGE_FIXTURE: OnceCell<EdgeFixture> = OnceCell::const_new();

impl EdgeFixture {
    async fn build() -> Self {
        let world = World::new();
        let (mut first, memory) = world.enrolled().await;
        let v1 = world.dispatch.identity_doc().unwrap();
        let (a, b) = (app(3), app(5));
        let v2 = world.approve(&mut first, &a).await;
        let v3 = world.approve(&mut first, &b).await;
        let a_id = a.keys.app_id_bytes();
        let b_id = b.keys.app_id_bytes();
        let a_record = world.dispatch.app(&a_id).record.unwrap();
        let b_record = world.dispatch.app(&b_id).record.unwrap();
        let source = first.install_id();
        let mem_v3_none = snapshot(&world, &memory);
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        first.revoke(a_id, None, confirmed()).await.unwrap_err();
        drop(first);
        let mem_v3_rev = snapshot(&world, &memory);

        let edge = at_the_edge(&world, &v3);
        let edge_json = serde_json::to_vec(edge.signed()).unwrap();
        let own_ahead = world.other_install_version(&edge, source);
        let other_next = world.other_install_version(&edge, OTHER);
        let backup_edge = backup(&world, &edge, Some(v3.hash()), &[&a, &b], &[]);
        let backup_edge_revoked = backup(&world, &edge, Some(v3.hash()), &[&a, &b], &[a_id]);
        let backup_own_ahead = backup(&world, &own_ahead, Some(edge.hash()), &[&a, &b], &[]);
        let backup_other = backup(&world, &other_next, Some(edge.hash()), &[&a, &b], &[]);

        let docs = EdgeDocs {
            source,
            a_id,
            a_keys: a.keys,
            b_keys: b.keys,
            a_record,
            b_record,
            v1,
            v2,
            v3,
            edge,
            edge_json,
            other_next,
            backup_edge,
            backup_edge_revoked,
            backup_own_ahead,
            backup_other,
        };

        let store_fresh = {
            let w = docs.world(None, &docs.backup_edge).await;
            let mem = Arc::new(MemoryStore::new());
            let faulty: Arc<dyn StateStore> =
                Arc::new(FaultStore::new(mem.clone(), StoreFault::StopAfter(1)));
            Signer::restore_new(w.env(faulty), w.keyring(), confirmed())
                .await
                .unwrap_err();
            snapshot(&w, &mem)
        };
        let store_own_none = docs
            .in_place_snapshot(&mem_v3_none, None, None, &docs.backup_edge)
            .await;
        let store_own_revocation = docs
            .in_place_snapshot(&mem_v3_rev, None, None, &docs.backup_edge)
            .await;
        let store_own_ahead_none = docs
            .in_place_snapshot(&mem_v3_none, Some(&own_ahead), None, &docs.backup_own_ahead)
            .await;
        let store_own_ahead_revocation = docs
            .in_place_snapshot(&mem_v3_rev, Some(&own_ahead), None, &docs.backup_own_ahead)
            .await;
        let store_other_none = docs
            .in_place_snapshot(
                &mem_v3_none,
                None,
                Some(&docs.other_next),
                &docs.backup_other,
            )
            .await;
        let store_other_revocation = docs
            .in_place_snapshot(
                &mem_v3_rev,
                None,
                Some(&docs.other_next),
                &docs.backup_other,
            )
            .await;

        Self {
            docs,
            store_fresh,
            store_own_none,
            store_own_revocation,
            store_own_ahead_none,
            store_own_ahead_revocation,
            store_other_none,
            store_other_revocation,
        }
    }

    async fn cell(&self, kind: Kind, cond: Cond) -> Cell {
        let rev = matches!(cond, Cond::Revocation);
        let (extra, backup_bytes, saved, base) = match kind {
            Kind::Fresh => (
                None,
                if rev {
                    &self.docs.backup_edge_revoked
                } else {
                    &self.docs.backup_edge
                },
                &self.store_fresh,
                self.docs.edge.version(),
            ),
            Kind::Own => (
                None,
                &self.docs.backup_edge,
                if rev {
                    &self.store_own_revocation
                } else {
                    &self.store_own_none
                },
                self.docs.edge.version(),
            ),
            Kind::OwnAhead => (
                None,
                &self.docs.backup_own_ahead,
                if rev {
                    &self.store_own_ahead_revocation
                } else {
                    &self.store_own_ahead_none
                },
                self.docs.edge.version(),
            ),
            Kind::Other => (
                Some(&self.docs.other_next),
                &self.docs.backup_other,
                if rev {
                    &self.store_other_revocation
                } else {
                    &self.store_other_none
                },
                self.docs.other_next.version(),
            ),
            other => panic!("unexpected size-edge kind: {other:?}"),
        };
        let world = self.docs.world(extra, backup_bytes).await;
        let store = Arc::new(MemoryStore::new());
        replace(&world, &store, saved);
        let signer = Signer::open(world.env(store.clone()), world.keyring())
            .await
            .unwrap();
        assert_eq!(signer.pending_key_recovery(), None);
        if matches!(cond, Cond::HomeserverDown) {
            *world.homeserver.failing_read_path.lock().unwrap() =
                Some(SIGNER_BACKUP_PATH.to_owned());
            *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
        }
        Cell {
            world,
            signer,
            store,
            base,
            source: self.docs.source,
            a: self.docs.a_id,
        }
    }
}

/// The world of one cell, the restored signer stopped at `stop` under `cond`, and what names
/// the installs in its end state.
struct Cell {
    world: World,
    signer: Signer,
    store: Arc<MemoryStore>,
    base: u64,
    source: [u8; 16],
    a: [u8; 16],
}

/// Build the cell, or the reason it can't be built.
async fn build(kind: Kind, stop: Stop, cond: Cond) -> Result<Cell, &'static str> {
    let raised = matches!(cond, Cond::Alarm | Cond::Unconfirmed | Cond::Managed);
    if raised && !matches!(stop, Stop::Owed) {
        return Err("raising it takes a resume, which finishes the pending delivery first");
    }
    let world = World::new();
    let (mut first, memory) = world.enrolled().await;
    let (a, b) = (app(3), app(5));
    world.approve(&mut first, &a).await;
    world.approve(&mut first, &b).await;
    let id = a.keys.app_id_bytes();
    let source = first.install_id();
    let in_place = !matches!(kind, Kind::Fresh | Kind::RecoveryFresh);
    let over_recovery = matches!(kind, Kind::RecoveryOwn | Kind::RecoveryFresh);
    if in_place && matches!(cond, Cond::Revocation | Cond::Unconfirmed) {
        world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/revoke".into(),
            after: 0,
        });
        first.revoke(id, None, confirmed()).await.unwrap_err();
    }
    let held = world.dispatch.identity_doc().unwrap();
    // The recovery left pending, with the backup gone while it was surveyed, then back.
    let pending = Arc::new(MemoryStore::new());
    if over_recovery {
        let kept = world
            .homeserver
            .files
            .lock()
            .unwrap()
            .remove(SIGNER_BACKUP_PATH)
            .unwrap();
        world.dispatch.fail_next(DispatchFault::LoseAnswer {
            path: "/enroll".into(),
        });
        if in_place {
            let shown = first.survey_key_recovery().await.unwrap();
            first
                .restore(KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]))
                .await
                .unwrap_err();
            assert!(first.pending_key_recovery().is_some());
        } else {
            let shown =
                Signer::survey_key_recovery_new(world.env(pending.clone()), world.keyring())
                    .await
                    .unwrap();
            Signer::restore_new(
                world.env(pending.clone()),
                world.keyring(),
                KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]),
            )
            .await
            .unwrap_err();
        }
        world.homeserver.set(SIGNER_BACKUP_PATH, kept);
    }
    drop(first);
    let mut base = held.version();
    if matches!(kind, Kind::OwnAhead) {
        let next = world.other_install_version(&held, source);
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup(&world, &next, Some(held.hash()), &[&a, &b], &[]),
        );
        let signed = change(&snapshot(&world, &memory), b"state", |state| {
            state["signed_through"] = next.version().into();
            state["signed_last"] = serde_json::to_value(next.hash()).unwrap();
        });
        replace(&world, &memory, &signed);
    }
    if matches!(kind, Kind::Other | Kind::Behind) {
        let install = if matches!(kind, Kind::Behind) {
            source
        } else {
            OTHER
        };
        let next = world.other_install_version(&held, install);
        world.dispatch.deliver_identity(&next).unwrap();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup(&world, &next, Some(held.hash()), &[&a, &b], &[]),
        );
        base = next.version();
    }
    let store = if in_place {
        memory
    } else if over_recovery {
        pending
    } else {
        Arc::new(MemoryStore::new())
    };
    // Over a pending recovery, the enrollment's answer read again is committed first, then
    // the takeover's records.
    let commits = if over_recovery { 2 } else { 1 };
    let faulty: Arc<dyn StateStore> = Arc::new(FaultStore::new(
        store.clone(),
        StoreFault::StopAfter(commits),
    ));
    if over_recovery {
        let shown = if in_place {
            Signer::open(world.env(store.clone()), world.keyring())
                .await
                .unwrap()
                .survey_key_recovery()
                .await
                .unwrap()
        } else {
            Signer::survey_key_recovery_new(world.env(store.clone()), world.keyring())
                .await
                .unwrap()
        };
        let confirmation = KeyRecoveryConfirmed::shown_and_confirmed(&shown, &[]);
        if in_place {
            let mut stopping = Signer::open(world.env(faulty), world.keyring())
                .await
                .unwrap();
            stopping.restore(confirmation).await.unwrap_err();
        } else {
            Signer::restore_new(world.env(faulty), world.keyring(), confirmation)
                .await
                .unwrap_err();
        }
    } else if in_place {
        let mut stopping = Signer::open(world.env(faulty), world.keyring())
            .await
            .unwrap();
        stopping.restore(confirmed()).await.unwrap_err();
    } else {
        Signer::restore_new(world.env(faulty), world.keyring(), confirmed())
            .await
            .unwrap_err();
    }
    let mut signer = Signer::open(world.env(store.clone()), world.keyring())
        .await
        .unwrap();
    assert_eq!(
        signer.pending_key_recovery(),
        None,
        "{kind:?}: the backup was taken"
    );
    let newest = signer.identity_doc().unwrap().unwrap();
    if !in_place && matches!(cond, Cond::Revocation) {
        let prev = world.backup().prev();
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup(&world, &newest, prev, &[&a, &b], &[id]),
        );
    }
    match cond {
        Cond::Alarm => {
            let published = world.homeserver.file(IDENTITY_PATH).unwrap();
            let mut body = newest.body().clone();
            body.record_max_age = Some(11);
            let other = IdentityDoc::sign(&world.key, body).unwrap();
            world
                .homeserver
                .set(IDENTITY_PATH, serde_json::to_vec(other.signed()).unwrap());
            let _ = signer.resume().await;
            world.homeserver.set(IDENTITY_PATH, published);
        }
        Cond::Unconfirmed => {
            world.dispatch.fail_next(DispatchFault::Replace {
                path: "/apps".into(),
                member: "identity".into(),
                value: serde_json::Value::Null,
            });
            if in_place {
                let _ = signer.complete_removals().await;
            } else {
                let _ = signer.revoke(id, None, confirmed()).await;
            }
            let alarm = signer
                .alerts()
                .iter()
                .find(|a| matches!(a, Alert::Rollback { .. }))
                .cloned()
                .expect("the copy left out raises an alarm");
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/apps".into(),
                after: 0,
            });
            let _ = signer.clear_alert(&occurrence(&signer, &alarm)).await;
        }
        Cond::Managed => {
            let taken = world.other_install_version(&newest, TAKER);
            world.dispatch.deliver_identity(&taken).unwrap();
            world.homeserver.set(
                SIGNER_BACKUP_PATH,
                backup(&world, &taken, Some(newest.hash()), &[&a, &b], &[]),
            );
            let _ = signer.resume().await;
        }
        _ => {}
    }
    let after = usize::from(matches!(kind, Kind::OwnAhead));
    match stop {
        Stop::Owed => {}
        Stop::Signed => {
            let install = signer.install_id();
            drop(signer);
            let ns = pubky_dispatch_signer::state::signer_namespace(&world.key.public());
            let signed_own = || {
                let Some(flow) = store.get(&ns, b"flow").unwrap() else {
                    return false;
                };
                let flow: serde_json::Value = serde_json::from_slice(&flow).unwrap();
                if flow["Deliver"]["step"] != "BackupWritten" {
                    return false;
                }
                let doc: SignedDoc =
                    serde_json::from_value(flow["Deliver"]["doc"].clone()).unwrap();
                let doc = IdentityDoc::verify(&doc, &world.key.public()).unwrap();
                doc.body().signer == install && doc.version() > newest.version()
            };
            let mut reached = signed_own();
            for _ in 0..12 {
                if reached {
                    break;
                }
                let faulty: Arc<dyn StateStore> =
                    Arc::new(FaultStore::new(store.clone(), StoreFault::StopAfter(1)));
                if let Ok(mut stopping) = Signer::open(world.env(faulty), world.keyring()).await {
                    let _ = stopping.resume().await;
                }
                reached = signed_own();
            }
            signer = Signer::open(world.env(store.clone()), world.keyring())
                .await
                .unwrap();
            if !reached {
                return Err("the own version isn't signed on this path");
            }
        }
        Stop::Pending => {
            world.dispatch.fail_next(DispatchFault::Unreachable {
                path: "/identity".into(),
                after,
            });
            let _ = signer.resume().await;
        }
        Stop::Lost => {
            world.dispatch.fail_next(DispatchFault::LoseAnswerAfter {
                path: "/identity".into(),
                after,
            });
            let _ = signer.resume().await;
        }
        Stop::Refused | Stop::Unverified => {
            if after > 0 {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: "/identity".into(),
                    after,
                });
                let _ = signer.resume().await;
            }
            world.dispatch.fail_next(DispatchFault::Error {
                path: "/identity".into(),
                code: match stop {
                    Stop::Refused => ErrorCode::BadRequest,
                    _ => ErrorCode::StaleIdentity,
                },
                current: match stop {
                    Stop::Refused => serde_json::Value::Null,
                    _ => serde_json::json!({ "identity": {} }),
                },
            });
            let _ = signer.resume().await;
        }
    }
    match cond {
        Cond::ServiceDown => {
            for _ in 0..40 {
                world.dispatch.fail_next(DispatchFault::Unreachable {
                    path: String::new(),
                    after: 0,
                });
            }
        }
        Cond::HomeserverDown => {
            *world.homeserver.failing_read_path.lock().unwrap() =
                Some(SIGNER_BACKUP_PATH.to_owned());
            *world.homeserver.failing_path.lock().unwrap() = Some(IDENTITY_PATH.to_owned());
        }
        _ => {}
    }
    Ok(Cell {
        world,
        signer,
        store,
        base,
        source,
        a: id,
    })
}

impl Cell {
    fn who(&self, install: [u8; 16]) -> &'static str {
        match install {
            i if i == self.signer.install_id() => "me",
            i if i == self.source => "src",
            OTHER => "oth",
            TAKER => "tkr",
            _ => "?",
        }
    }

    fn doc(&self, doc: Option<IdentityDoc>) -> String {
        doc.map_or("-".into(), |d| {
            let removes = if d.body().removed.iter().any(|r| r.app_id == self.a) {
                "x"
            } else {
                ""
            };
            format!(
                "{}{}{removes}",
                d.version() as i64 - self.base as i64,
                self.who(d.body().signer)
            )
        })
    }

    fn err(&self, result: &Result<(), SignerError>) -> String {
        match result {
            Ok(()) => "ok".into(),
            Err(SignerError::NotNamed { install }) => format!("NotNamed:{}", self.who(*install)),
            Err(SignerError::Refused(refusal)) => format!("{refusal:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap()
                .into(),
            Err(other) => format!("{other:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap()
                .into(),
        }
    }

    /// The saved flow's kind (`-` for none) and whether the version naming this install is
    /// owed (`o`), as the store holds them.
    fn saved(&self) -> String {
        let ns = pubky_dispatch_signer::state::signer_namespace(&self.world.key.public());
        let read = |key: &[u8]| {
            self.store
                .get(&ns, key)
                .unwrap()
                .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        };
        let flow = read(b"flow")
            .and_then(|flow| flow.as_object().and_then(|o| o.keys().next().cloned()))
            .unwrap_or_else(|| "-".into());
        let owed = read(b"state")
            .and_then(|state| state.get("owes_own_version").and_then(|v| v.as_bool()))
            .unwrap_or(false);
        format!("{flow}{}", if owed { "/o" } else { "" })
    }

    /// Status, the saved flow and owed version, newest, the Dispatch's copy, the backup (with
    /// `r` when it revokes the first app), the published copy, whether the Dispatch took that
    /// app's revocation, the error.
    fn state(&self, result: &Result<(), SignerError>) -> String {
        let status = match self.signer.status() {
            SignerStatus::Signing => "S".into(),
            SignerStatus::Alarm => "A".into(),
            SignerStatus::ManagedBy { install } => format!("M:{}", self.who(install)),
            other => format!("{other:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap()
                .into(),
        };
        let backup = self
            .world
            .homeserver
            .file(SIGNER_BACKUP_PATH)
            .map_or("-".into(), |_| {
                let records = self.world.backup();
                let revokes = if records.revoked_apps().contains(&self.a) {
                    "r"
                } else {
                    ""
                };
                format!(
                    "{}{revokes}",
                    self.doc(Some(records.identity_doc().clone()))
                )
            });
        let revoked = if self.world.dispatch.app(&self.a).revoked_at.is_some() {
            "y"
        } else {
            "n"
        };
        format!(
            "{status} fl={} new={} disp={} bk={backup} pub={} rev={revoked} {}",
            self.saved(),
            self.doc(self.signer.identity_doc().unwrap()),
            self.doc(self.world.dispatch.identity_doc()),
            self.doc(
                self.world
                    .homeserver
                    .file(IDENTITY_PATH)
                    .map(|_| self.world.published().unwrap())
            ),
            self.err(result),
        )
    }
}

/// Run-specific install IDs and verified `IdentityDoc` hashes whose random install IDs are
/// canonicalized into role labels while keeping all durable contents, hash relationships,
/// and unknown hashes verbatim.
struct NormalizeCtx {
    identity: [u8; 32],
    me: [u8; 16],
    source: [u8; 16],
    fold_other: bool,
    known_docs: BTreeMap<[u8; 32], serde_json::Value>,
}

impl NormalizeCtx {
    fn for_cell(cell: &Cell, fold_other: bool) -> Self {
        let mut ctx = Self {
            identity: cell.world.key.public(),
            me: cell.signer.install_id(),
            source: cell.source,
            fold_other,
            known_docs: BTreeMap::new(),
        };
        for doc in cell.world.sent_docs() {
            ctx.register_doc(&doc);
        }
        if let Some(doc) = cell.signer.identity_doc().unwrap() {
            ctx.register_doc(&doc);
        }
        if cell.world.homeserver.file(SIGNER_BACKUP_PATH).is_some() {
            ctx.register_doc(cell.world.backup().identity_doc());
        }
        ctx
    }

    fn role_value(&self, install: [u8; 16]) -> serde_json::Value {
        if install == self.source {
            "src".into()
        } else if install == self.me {
            "me".into()
        } else if install == OTHER {
            if self.fold_other {
                "src".into()
            } else {
                "oth".into()
            }
        } else if install == TAKER {
            "tkr".into()
        } else {
            serde_json::json!({ "raw_install": install })
        }
    }

    fn identity_body_value(&self, doc: &IdentityDoc) -> serde_json::Value {
        let mut body = serde_json::to_value(doc.body()).unwrap();
        body["signer"] = self.role_value(doc.body().signer);
        body
    }

    fn register_doc(&mut self, doc: &IdentityDoc) {
        let value = self.identity_body_value(doc);
        self.known_docs.insert(doc.hash(), value);
    }

    fn normalize_signed_identity(&self, value: &serde_json::Value) -> serde_json::Value {
        let signed: SignedDoc = serde_json::from_value(value.clone()).unwrap();
        let doc = IdentityDoc::verify(&signed, &self.identity).unwrap();
        self.identity_body_value(&doc)
    }

    fn normalize_opt_install(&self, value: &serde_json::Value) -> serde_json::Value {
        if value.is_null() {
            return serde_json::Value::Null;
        }
        let install: [u8; 16] = serde_json::from_value(value.clone()).unwrap();
        self.role_value(install)
    }

    fn normalize_opt_doc_hash(&self, value: &serde_json::Value) -> serde_json::Value {
        if value.is_null() {
            return serde_json::Value::Null;
        }
        let hash: [u8; 32] = serde_json::from_value(value.clone()).unwrap();
        match self.known_docs.get(&hash) {
            Some(doc) => serde_json::json!({ "known_doc": doc }),
            None => serde_json::json!({ "raw_hash": hash }),
        }
    }
}

/// Full normalized durable store records (`state`, `flow`, `spent`) right after a restore
/// commits, normalizing only per-run random install IDs and the `IdentityDoc` hashes derived
/// from them while preserving every `SignerState` field, full verified `IdentityBody`, exact
/// `newest.prev` and `signed_last` targets, every `StoredPart` entry and order, every full
/// verified `AppCertBody` and hash, and full `Flow` and `spent` payloads.
#[derive(Debug, PartialEq, Eq)]
struct NormalizedDurableState {
    state: serde_json::Value,
    flow: serde_json::Value,
    spent: Option<Vec<u8>>,
}

fn normalize_flow_value(flow_bytes: Option<&[u8]>, ctx: &NormalizeCtx) -> serde_json::Value {
    let Some(bytes) = flow_bytes else {
        return serde_json::Value::Null;
    };
    let mut flow: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    if let Some(deliver) = flow
        .get_mut("Deliver")
        .and_then(serde_json::Value::as_object_mut)
    {
        if let Some(doc) = deliver.get("doc").cloned() {
            deliver.insert("doc".into(), ctx.normalize_signed_identity(&doc));
        }
        if let Some(prev) = deliver.get("prev").cloned() {
            deliver.insert("prev".into(), ctx.normalize_opt_doc_hash(&prev));
        }
    }
    flow
}

fn normalize_durable_state(
    state_bytes: &[u8],
    flow_bytes: Option<&[u8]>,
    spent_bytes: Option<&[u8]>,
    ctx: &NormalizeCtx,
) -> NormalizedDurableState {
    let mut state: serde_json::Value = serde_json::from_slice(state_bytes).unwrap();
    let install: [u8; 16] = serde_json::from_value(state["install"].clone()).unwrap();
    state["install"] = ctx.role_value(install);
    state["managed_by"] = ctx.normalize_opt_install(&state["managed_by"]);
    state["handed_over_to"] = ctx.normalize_opt_install(&state["handed_over_to"]);

    if let Some(newest) = state
        .get_mut("newest")
        .and_then(serde_json::Value::as_object_mut)
    {
        let doc = ctx.normalize_signed_identity(&newest["doc"]);
        let prev = ctx.normalize_opt_doc_hash(&newest["prev"]);
        newest.insert("doc".into(), doc);
        newest.insert("prev".into(), prev);
    }
    state["signed_last"] = ctx.normalize_opt_doc_hash(&state["signed_last"]);
    state["homeserver_other"] = ctx.normalize_opt_doc_hash(&state["homeserver_other"]);
    state["republish_over"] = ctx.normalize_opt_doc_hash(&state["republish_over"]);
    state["handover_conflict"] = ctx.normalize_opt_doc_hash(&state["handover_conflict"]);
    if !state["recovery_base"].is_null() {
        state["recovery_base"] = ctx.normalize_signed_identity(&state["recovery_base"]);
    }
    if let Some(handing_over) = state
        .get_mut("handing_over")
        .and_then(serde_json::Value::as_object_mut)
    {
        let doc = ctx.normalize_signed_identity(&handing_over["doc"]);
        let abort = ctx.normalize_opt_doc_hash(&handing_over["abort"]);
        handing_over.insert("doc".into(), doc);
        handing_over.insert("abort".into(), abort);
        if let Some(take_back) = handing_over
            .get_mut("take_back")
            .and_then(serde_json::Value::as_object_mut)
        {
            let tb_doc = ctx.normalize_signed_identity(&take_back["doc"]);
            let tb_prev = ctx.normalize_opt_doc_hash(&take_back["prev"]);
            let tb_from = ctx.normalize_opt_install(&take_back["from"]);
            take_back.insert("doc".into(), tb_doc);
            take_back.insert("prev".into(), tb_prev);
            take_back.insert("from".into(), tb_from);
        }
    }

    let certs: Vec<SignedDoc> = serde_json::from_value(state["certs"].clone()).unwrap();
    let mut norm_certs: Vec<([u8; 16], [u8; 32], serde_json::Value)> = certs
        .iter()
        .map(|signed| {
            let cert = AppCert::verify(signed, &ctx.identity).unwrap();
            let body = serde_json::to_value(cert.body()).unwrap();
            (
                cert.app_id(),
                cert.hash(),
                serde_json::json!({ "hash": cert.hash(), "body": body }),
            )
        })
        .collect();
    norm_certs.sort_by_key(|(app_id, hash, _)| (*app_id, *hash));
    state["certs"] =
        serde_json::Value::Array(norm_certs.into_iter().map(|(_, _, entry)| entry).collect());

    let parts: Vec<StoredPart> = serde_json::from_value(state["bundle_parts"].clone()).unwrap();
    state["bundle_parts"] = serde_json::to_value(&parts).unwrap();

    NormalizedDurableState {
        state,
        flow: normalize_flow_value(flow_bytes, ctx),
        spent: spent_bytes.map(ToOwned::to_owned),
    }
}

fn normalized_durable_state(cell: &Cell, fold_other: bool) -> NormalizedDurableState {
    let ns = namespace(&cell.world);
    let state_bytes = cell.store.get(&ns, b"state").unwrap().unwrap();
    let flow_bytes = cell.store.get(&ns, b"flow").unwrap();
    let spent_bytes = cell.store.get(&ns, b"spent").unwrap();
    let raw_state: serde_json::Value = serde_json::from_slice(&state_bytes).unwrap();
    let install: [u8; 16] = serde_json::from_value(raw_state["install"].clone()).unwrap();
    assert_eq!(install, cell.signer.install_id());
    let ctx = NormalizeCtx::for_cell(cell, fold_other);
    normalize_durable_state(
        &state_bytes,
        flow_bytes.as_deref(),
        spent_bytes.as_deref(),
        &ctx,
    )
}

/// The distinct versions sent to the Dispatch so far.
fn signed(world: &World) -> usize {
    world
        .sent_docs()
        .iter()
        .map(IdentityDoc::hash)
        .collect::<std::collections::BTreeSet<_>>()
        .len()
}

async fn run(kind: Kind, stop: Stop, cond: Cond, call: Call) -> String {
    let mut cell = match build(kind, stop, cond).await {
        Ok(cell) => cell,
        Err(reason) => return format!("skip: {reason}"),
    };
    let before = signed(&cell.world);
    let end = run_call(&mut cell, call).await;
    if !matches!(stop, Stop::Refused | Stop::Unverified) {
        if call == Call::Resume
            && !matches!(
                (kind, stop, cond),
                (Kind::OwnAhead, Stop::Owed, Cond::Unconfirmed)
            )
        {
            let second = cell.signer.resume().await;
            let again = cell.state(&second);
            assert_eq!(
                again, end,
                "{kind:?} {stop:?} {cond:?}: repeated resume did not converge"
            );
        }
        return end;
    }
    let after = signed(&cell.world);
    for _ in 0..3 {
        let again = cell.signer.resume().await;
        if call == Call::Resume {
            assert_eq!(
                cell.state(&again),
                end,
                "{kind:?} {stop:?} {cond:?}: repeated resume changed state"
            );
        }
    }
    format!(
        "{end} signed=+{}/+{}",
        after - before,
        signed(&cell.world) - after
    )
}

async fn run_too_large(
    fixture: &EdgeFixture,
    kind: Kind,
    cond: Cond,
    call: Call,
) -> (String, Cell) {
    let mut cell = fixture.cell(kind, cond).await;
    let before = signed(&cell.world);
    if matches!((kind, call), (Kind::Own, Call::CloseAccount)) {
        cell.world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
    }
    let end = run_call(&mut cell, call).await;
    let after = signed(&cell.world);
    for _ in 0..3 {
        let _ = cell.signer.resume().await;
    }
    let end = format!(
        "{end} signed=+{}/+{}",
        after - before,
        signed(&cell.world) - after
    );
    let purged = cell.signer.purge_removed(filler(0).app_id).await.map(drop);
    let out = format!("{end} purge={}", cell.err(&purged));
    (out, cell)
}

async fn run_call(cell: &mut Cell, call: Call) -> String {
    match call {
        Call::Resume => {
            let result = cell.signer.resume().await;
            cell.state(&result)
        }
        Call::RunDue => {
            let result = cell.signer.run_due().await.map(drop);
            cell.state(&result)
        }
        Call::CompleteRemovals => {
            let result = cell.signer.complete_removals().await.map(drop);
            cell.state(&result)
        }
        Call::SetRecordMaxAge => {
            let result = cell.signer.set_record_max_age(Some(3_600)).await.map(drop);
            cell.state(&result)
        }
        Call::DeclareProviderLoss => {
            let result = cell
                .signer
                .declare_provider_loss(DISPATCH_ORIGIN, confirmed())
                .await
                .map(drop);
            cell.state(&result)
        }
        Call::CloseAccount => {
            let result = cell.signer.close_account(confirmed()).await.map(drop);
            cell.state(&result)
        }
        Call::ServeFullBundles => {
            let result = cell.signer.serve_full_bundles().await.map(drop);
            cell.state(&result)
        }
    }
}

fn expected_row(table: &'static str, entry: &str) -> Option<&'static str> {
    table
        .lines()
        .filter_map(|line| line.split_once(" => "))
        .find(|(cell, _)| *cell == entry)
        .map(|(_, end)| end)
}

/// The end state of every base cell (`Fresh`, `Own`, `OwnAhead`, `Other` over `Owed`,
/// `Pending`, `Lost`, `Refused`): status (`S` signing, `A` alarm, `M:` managed by), the saved
/// flow (`-` for none, `/o` while the version naming the install is owed), then the version
/// and signer of the newest, the Dispatch's copy, the backup and the published copy, relative
/// to the version restored (`x`: removes the first app; `r`: the backup revokes it), whether
/// the Dispatch took that app's revocation, and the call's answer.
const EXPECTED: &str = "
Fresh Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Owed None CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm Resume => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n ok
Fresh Owed Alarm RunDue => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm CompleteRemovals => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm SetRecordMaxAge => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm DeclareProviderLoss => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm CloseAccount => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Fresh Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Owed Unconfirmed CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed CloseAccount => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Owed ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Owed ServiceDown CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown Resume => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver
Fresh Owed HomeserverDown RunDue => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver
Fresh Owed HomeserverDown CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Managed Resume => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n ok
Fresh Owed Managed RunDue => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed CompleteRemovals => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed SetRecordMaxAge => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed DeclareProviderLoss => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed CloseAccount => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Owed Revocation CompleteRemovals => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation CloseAccount => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Pending None CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Pending ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Pending Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=y FlowInProgress
Fresh Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending Revocation CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Lost None CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown Resume => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n Dispatch
Fresh Lost ServiceDown RunDue => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n Dispatch
Fresh Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Lost Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=y FlowInProgress
Fresh Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost Revocation CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Own Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Owed None CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm Resume => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n ok
Own Owed Alarm RunDue => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm CompleteRemovals => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm SetRecordMaxAge => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm DeclareProviderLoss => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm CloseAccount => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Own Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Owed Unconfirmed CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed CloseAccount => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Owed ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Owed ServiceDown CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown Resume => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Owed HomeserverDown RunDue => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Owed HomeserverDown CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Managed Resume => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n ok
Own Owed Managed RunDue => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed CompleteRemovals => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed SetRecordMaxAge => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed DeclareProviderLoss => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed CloseAccount => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Owed Revocation CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Revocation SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Revocation DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Revocation CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Pending None CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
Own Pending None CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Pending Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
Own Pending Revocation CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Lost None CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost None SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
Own Lost None CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown Resume => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown RunDue => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Lost Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=y FlowInProgress
Own Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
Own Lost Revocation CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
OwnAhead Owed None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Owed None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Owed None CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm Resume => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n ok
OwnAhead Owed Alarm RunDue => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm CompleteRemovals => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm SetRecordMaxAge => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm DeclareProviderLoss => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm CloseAccount => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Unconfirmed Resume => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y Alarm
OwnAhead Owed Unconfirmed RunDue => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y Alarm
OwnAhead Owed Unconfirmed CompleteRemovals => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed CloseAccount => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed ServiceDown Resume => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n Dispatch
OwnAhead Owed ServiceDown RunDue => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n Dispatch
OwnAhead Owed ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown Resume => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Owed HomeserverDown RunDue => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Owed HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Managed Resume => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n ok
OwnAhead Owed Managed RunDue => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed CompleteRemovals => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed SetRecordMaxAge => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed DeclareProviderLoss => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed CloseAccount => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Owed Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Owed Revocation CompleteRemovals => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Revocation DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Revocation CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Pending None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Pending None CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok
OwnAhead Pending None CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown Resume => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown RunDue => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Pending Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Pending Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok
OwnAhead Pending Revocation CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Lost None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Lost None CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok
OwnAhead Lost None CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown Resume => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown RunDue => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Lost Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Lost Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok
OwnAhead Lost Revocation CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
Other Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Owed None CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm Resume => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n ok
Other Owed Alarm RunDue => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm CompleteRemovals => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm SetRecordMaxAge => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm DeclareProviderLoss => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm CloseAccount => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Other Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Owed Unconfirmed CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed CloseAccount => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Owed ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Owed ServiceDown CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown Resume => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver
Other Owed HomeserverDown RunDue => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver
Other Owed HomeserverDown CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Managed Resume => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n ok
Other Owed Managed RunDue => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed CompleteRemovals => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed SetRecordMaxAge => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed DeclareProviderLoss => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed CloseAccount => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Owed Revocation CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Revocation SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Revocation DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Revocation CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Pending None CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Pending ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Pending Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Lost None CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown Resume => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n Dispatch
Other Lost ServiceDown RunDue => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n Dispatch
Other Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Lost Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=y FlowInProgress
Other Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Fresh Refused None Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused None RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused ServiceDown RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused HomeserverDown RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation Resume => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n ok signed=+0/+0
Fresh Refused Revocation RunDue => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation CompleteRemovals => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation CloseAccount => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Own Refused None Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None SetRecordMaxAge => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+1/+0
Own Refused None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+1/+0
Own Refused None CloseAccount => Erased fl=- new=0me disp=- bk=0me pub=- rev=n ok signed=+0/+0
Own Refused ServiceDown Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown SetRecordMaxAge => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown DeclareProviderLoss => Recovering fl=Recover new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused HomeserverDown Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused HomeserverDown RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown SetRecordMaxAge => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown DeclareProviderLoss => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused Revocation Resume => S fl=- new=0me disp=0me bk=0mer pub=0me rev=n ok signed=+0/+0
Own Refused Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Own Refused Revocation CompleteRemovals => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Own Refused Revocation SetRecordMaxAge => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok signed=+1/+0
Own Refused Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+2/+0
Own Refused Revocation CloseAccount => Erased fl=- new=0me disp=- bk=0me pub=- rev=n ok signed=+0/+0
OwnAhead Refused None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
OwnAhead Refused None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
OwnAhead Refused None CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n ok signed=+0/+0
OwnAhead Refused None SetRecordMaxAge => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok signed=+1/+0
OwnAhead Refused None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok signed=+1/+0
OwnAhead Refused None CloseAccount => Erased fl=- new=1me disp=- bk=1me pub=- rev=n ok signed=+0/+0
OwnAhead Refused ServiceDown Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown RunDue => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown SetRecordMaxAge => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown DeclareProviderLoss => Recovering fl=Recover new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown CloseAccount => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused HomeserverDown Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown RunDue => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown SetRecordMaxAge => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown DeclareProviderLoss => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown CloseAccount => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok signed=+0/+0
OwnAhead Refused Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+1/+0
OwnAhead Refused Revocation CompleteRemovals => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+1/+0
OwnAhead Refused Revocation SetRecordMaxAge => S fl=- new=3me disp=3me bk=3mer pub=3me rev=n ok signed=+1/+0
OwnAhead Refused Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok signed=+2/+0
OwnAhead Refused Revocation CloseAccount => Erased fl=- new=1me disp=- bk=1me pub=- rev=n ok signed=+0/+0
Other Refused None Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused None RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused ServiceDown RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused HomeserverDown RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused Revocation RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
";

/// The end state of every size-edge cell (`Fresh`, `Own`, `OwnAhead`, `Other` over `None`,
/// `Revocation`, `HomeserverDown` and the five calls that distinguish size-edge behavior),
/// followed by `signed=+N/+M` and `purge=<result>`.
const TOO_LARGE_EXPECTED: &str = "
Fresh TooLarge None Resume => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n IdentityTooLarge signed=+0/+0 purge=ok
Fresh TooLarge None CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0 purge=ok
Fresh TooLarge None DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Fresh TooLarge HomeserverDown Resume => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver signed=+0/+0 purge=Homeserver
Fresh TooLarge HomeserverDown CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver signed=+0/+0 purge=Homeserver
Fresh TooLarge HomeserverDown DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Fresh TooLarge Revocation Resume => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n IdentityTooLarge signed=+0/+0 purge=ok
Fresh TooLarge Revocation CompleteRemovals => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n ok signed=+0/+0 purge=ok
Fresh TooLarge Revocation DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Own TooLarge None Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0 purge=ok
Own TooLarge None CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0 purge=ok
Own TooLarge None DeclareProviderLoss => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+1/+0 purge=ok
Own TooLarge HomeserverDown Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0 purge=Homeserver
Own TooLarge HomeserverDown CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0 purge=Homeserver
Own TooLarge HomeserverDown DeclareProviderLoss => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0 purge=Homeserver
Own TooLarge Revocation Resume => S fl=- new=0me disp=0me bk=0mer pub=0me rev=n ok signed=+0/+0 purge=ok
Own TooLarge Revocation CompleteRemovals => S fl=- new=1mex disp=1mex bk=1mexr pub=1mex rev=y ok signed=+1/+0 purge=ok
Own TooLarge Revocation DeclareProviderLoss => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+2/+0 purge=ok
OwnAhead TooLarge None Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n IdentityTooLarge signed=+1/+0 purge=ok
OwnAhead TooLarge None CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
OwnAhead TooLarge None DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
OwnAhead TooLarge HomeserverDown Resume => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+1/+0 purge=Homeserver
OwnAhead TooLarge HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=Homeserver
OwnAhead TooLarge HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=Homeserver
OwnAhead TooLarge Revocation Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n IdentityTooLarge signed=+1/+0 purge=ok
OwnAhead TooLarge Revocation CompleteRemovals => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y Alarm signed=+0/+0 purge=Alarm
OwnAhead TooLarge Revocation DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
Other TooLarge None Resume => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n IdentityTooLarge signed=+0/+0 purge=ok
Other TooLarge None CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0 purge=ok
Other TooLarge None DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
Other TooLarge HomeserverDown Resume => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver signed=+0/+0 purge=Homeserver
Other TooLarge HomeserverDown CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver signed=+0/+0 purge=Homeserver
Other TooLarge HomeserverDown DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Other TooLarge Revocation Resume => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n IdentityTooLarge signed=+0/+0 purge=ok
Other TooLarge Revocation CompleteRemovals => S fl=- new=1mex disp=1mex bk=1mexr pub=1mex rev=y ok signed=+1/+0 purge=ok
Other TooLarge Revocation DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
Fresh TooLarge None CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Fresh TooLarge None ServeFullBundles => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Fresh TooLarge HomeserverDown CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Fresh TooLarge HomeserverDown ServeFullBundles => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Fresh TooLarge Revocation CloseAccount => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Fresh TooLarge Revocation ServeFullBundles => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0 purge=ok
Own TooLarge None CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0 purge=ok
Own TooLarge None ServeFullBundles => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0 purge=ok
Own TooLarge HomeserverDown CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0 purge=Homeserver
Own TooLarge HomeserverDown ServeFullBundles => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0 purge=Homeserver
Own TooLarge Revocation CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0 purge=ok
Own TooLarge Revocation ServeFullBundles => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0 purge=ok
OwnAhead TooLarge None CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
OwnAhead TooLarge None ServeFullBundles => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
OwnAhead TooLarge HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=Homeserver
OwnAhead TooLarge HomeserverDown ServeFullBundles => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=Homeserver
OwnAhead TooLarge Revocation CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
OwnAhead TooLarge Revocation ServeFullBundles => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress signed=+0/+1 purge=ok
Other TooLarge None CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
Other TooLarge None ServeFullBundles => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
Other TooLarge HomeserverDown CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Other TooLarge HomeserverDown ServeFullBundles => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=Homeserver
Other TooLarge Revocation CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
Other TooLarge Revocation ServeFullBundles => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0 purge=ok
";

/// Run every cell of `kind` over `[Owed, Pending, Lost, Refused]` and the six core calls,
/// checking each end against `EXPECTED` and verifying every entry of `kind` is matched.
async fn walk(kind: Kind) {
    let kind_name = format!("{kind:?}");
    let mut unmatched: std::collections::BTreeSet<&str> = EXPECTED
        .lines()
        .filter_map(|line| line.split_once(" => "))
        .map(|(cell, _)| cell)
        .filter(|cell| cell.split(' ').next() == Some(kind_name.as_str()))
        .collect();
    let mut differ = Vec::new();
    for stop in [Stop::Owed, Stop::Pending, Stop::Lost, Stop::Refused] {
        for cond in [
            Cond::None,
            Cond::Alarm,
            Cond::Unconfirmed,
            Cond::ServiceDown,
            Cond::HomeserverDown,
            Cond::Managed,
            Cond::Revocation,
        ] {
            for call in [
                Call::Resume,
                Call::RunDue,
                Call::CompleteRemovals,
                Call::SetRecordMaxAge,
                Call::DeclareProviderLoss,
                Call::CloseAccount,
            ] {
                let entry = format!("{kind_name} {stop:?} {cond:?} {call:?}");
                let got = run(kind, stop, cond, call).await;
                unmatched.remove(entry.as_str());
                let want = expected_row(EXPECTED, &entry);
                if matches!(stop, Stop::Refused)
                    && !got.starts_with("skip: ")
                    && !got.contains("/+0")
                {
                    differ.push(format!("{entry}: a resume signed again: {got}"));
                }
                let skipped = want.is_none() && got.starts_with("skip: ");
                if !skipped && want != Some(got.as_str()) {
                    differ.push(format!("{entry}: want {want:?}, got {got}"));
                }
            }
        }
    }
    differ.extend(
        unmatched
            .iter()
            .map(|cell| format!("{cell}: matched by no {kind:?} cell")),
    );
    assert!(
        differ.is_empty(),
        "{} cells differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

async fn assert_post_commit_equivalent(kind: Kind, base: Kind, fold_other: bool) {
    for cond in [Cond::None, Cond::Revocation] {
        let mut cell = build(kind, Stop::Owed, cond).await.unwrap();
        let mut expected = build(base, Stop::Owed, cond).await.unwrap();
        assert_eq!(
            normalized_durable_state(&cell, fold_other),
            normalized_durable_state(&expected, fold_other),
            "{kind:?} vs {base:?} under {cond:?}: durable state differs after commit"
        );
        let got_res = cell.signer.resume().await;
        let exp_res = expected.signer.resume().await;
        let got_state = cell.state(&got_res);
        let exp_state = if fold_other {
            expected.state(&exp_res).replace("oth", "src")
        } else {
            expected.state(&exp_res)
        };
        assert_eq!(
            got_state, exp_state,
            "{kind:?} vs {base:?} under {cond:?}: resume outcome differs"
        );
    }

    // Walk remaining Owed conditions and non-Owed stops for each alias kind against its
    // base kind's expected outcomes, catching dispatch/homeserver or pre-commit divergence.
    for (stop, cond) in [
        (Stop::Owed, Cond::Alarm),
        (Stop::Owed, Cond::Unconfirmed),
        (Stop::Owed, Cond::Managed),
        (Stop::Owed, Cond::ServiceDown),
        (Stop::Owed, Cond::HomeserverDown),
        (Stop::Pending, Cond::None),
        (Stop::Lost, Cond::None),
        (Stop::Refused, Cond::None),
    ] {
        let got = run(kind, stop, cond, Call::Resume).await;
        let entry = format!("{base:?} {stop:?} {cond:?} Resume");
        let want = expected_row(EXPECTED, &entry)
            .map(|end| {
                if fold_other {
                    end.replace("oth", "src")
                } else {
                    end.to_owned()
                }
            })
            .unwrap_or_else(|| panic!("missing expected row for {entry}"));
        assert_eq!(got, want, "{kind:?} {stop:?} {cond:?} Resume");
    }
}

async fn check_too_large(kinds: &[Kind]) {
    let fixture = EDGE_FIXTURE.get_or_init(EdgeFixture::build).await;
    let kind_names: Vec<String> = kinds.iter().map(|k| format!("{k:?}")).collect();
    let mut unmatched: std::collections::BTreeSet<&str> = TOO_LARGE_EXPECTED
        .lines()
        .filter_map(|line| line.split_once(" => "))
        .map(|(cell, _)| cell)
        .filter(|cell| {
            cell.split(' ')
                .next()
                .is_some_and(|k| kind_names.iter().any(|name| name == k))
        })
        .collect();
    let mut differ = Vec::new();
    for &kind in kinds {
        let foreign = matches!(kind, Kind::Fresh | Kind::Other);
        let replayed = matches!(kind, Kind::OwnAhead);
        for cond in [Cond::None, Cond::Revocation, Cond::HomeserverDown] {
            for call in [
                Call::Resume,
                Call::CompleteRemovals,
                Call::DeclareProviderLoss,
                Call::CloseAccount,
                Call::ServeFullBundles,
            ] {
                let entry = format!("{kind:?} TooLarge {cond:?} {call:?}");
                let (got, mut cell) = run_too_large(fixture, kind, cond, call).await;
                unmatched.remove(entry.as_str());
                let want = expected_row(TOO_LARGE_EXPECTED, &entry);
                if !got.contains("/+0") && !(replayed && got.contains("/+1")) {
                    differ.push(format!("{entry}: a resume signed again: {got}"));
                }
                if got.ends_with("purge=FlowInProgress") {
                    differ.push(format!("{entry}: room can't be made: {got}"));
                }
                if foreign
                    && matches!(call, Call::CloseAccount | Call::ServeFullBundles)
                    && !got.contains(" FlowInProgress signed=+0/+0 ")
                {
                    differ.push(format!("{entry}: ran in the owed version's place: {got}"));
                }
                if want != Some(got.as_str()) {
                    differ.push(format!("{entry}: want {want:?}, got {got}"));
                }
                // After the purge makes room, later versions are signed and backed up normally
                // (Dispatch wire 3.3, 3.13).
                if matches!(
                    (kind, cond, call),
                    (Kind::Own | Kind::Other, Cond::None, Call::Resume)
                ) {
                    let purged = cell.signer.identity_doc().unwrap().unwrap();
                    assert_eq!(purged.body().signer, cell.signer.install_id());
                    assert!(
                        !purged
                            .body()
                            .removed
                            .iter()
                            .any(|r| r.app_id == filler(0).app_id)
                    );
                    assert_eq!(
                        cell.world.dispatch.identity_doc().unwrap().hash(),
                        purged.hash()
                    );
                    cell.signer.resume().await.unwrap();
                    assert_eq!(cell.world.backup().identity_doc().hash(), purged.hash());
                    let next = cell.signer.purge_removed(filler(1).app_id).await.unwrap();
                    assert_eq!(
                        cell.world.dispatch.identity_doc().unwrap().hash(),
                        next.hash()
                    );
                    assert_eq!(cell.world.backup().identity_doc().hash(), next.hash());
                }
            }
        }
    }
    differ.extend(
        unmatched
            .iter()
            .map(|cell| format!("{cell}: matched by no size-edge cell")),
    );
    assert!(
        differ.is_empty(),
        "{} size-edge cells differ:\n{}",
        differ.len(),
        differ.join("\n")
    );
}

#[tokio::test]
async fn test_restore_matrix_fresh() {
    walk(Kind::Fresh).await;
}

#[tokio::test]
async fn test_restore_matrix_own() {
    walk(Kind::Own).await;
}

#[tokio::test]
async fn test_restore_matrix_own_ahead() {
    walk(Kind::OwnAhead).await;
}

#[tokio::test]
async fn test_restore_matrix_other() {
    walk(Kind::Other).await;
}

#[tokio::test]
async fn test_restore_matrix_behind_matches_other_after_commit() {
    assert_post_commit_equivalent(Kind::Behind, Kind::Other, true).await;
}

#[tokio::test]
async fn test_restore_matrix_recovery_own_matches_own_after_commit() {
    assert_post_commit_equivalent(Kind::RecoveryOwn, Kind::Own, false).await;
}

#[tokio::test]
async fn test_restore_matrix_recovery_fresh_matches_fresh_after_commit() {
    assert_post_commit_equivalent(Kind::RecoveryFresh, Kind::Fresh, false).await;
}

#[tokio::test]
async fn test_restore_matrix_normalized_state_catches_same_length_mutations() {
    let cell = build(Kind::Own, Stop::Owed, Cond::Revocation)
        .await
        .unwrap();
    let ns = namespace(&cell.world);
    let sent = cell.world.sent_docs();
    assert_eq!(sent.len(), 3, "expected v1, v2, and v3 in sent_docs");
    let (v1, v2, v3) = (&sent[0], &sent[1], &sent[2]);

    let mut base_state: serde_json::Value =
        serde_json::from_slice(&cell.store.get(&ns, b"state").unwrap().unwrap()).unwrap();
    let spent = cell.store.get(&ns, b"spent").unwrap();
    let ctx = NormalizeCtx::for_cell(&cell, false);

    let certs: Vec<SignedDoc> = serde_json::from_value(base_state["certs"].clone()).unwrap();
    assert_eq!(certs.len(), 2);
    let cert0 = AppCert::verify(&certs[0], &cell.world.key.public()).unwrap();
    let cert1 = AppCert::verify(&certs[1], &cell.world.key.public()).unwrap();
    let base_parts = vec![
        StoredPart {
            app_id: cert0.app_id(),
            first_epoch: 1,
            last_epoch: 1,
            cert: cert0.hash(),
        },
        StoredPart {
            app_id: cert1.app_id(),
            first_epoch: 1,
            last_epoch: 1,
            cert: cert1.hash(),
        },
    ];
    base_state["signed_last"] = serde_json::to_value(v3.hash()).unwrap();
    base_state["bundle_parts"] = serde_json::to_value(&base_parts).unwrap();
    let base_flow = serde_json::json!({
        "Deliver": {
            "account": base_state["service"].clone(),
            "doc": v3.signed(),
            "prev": v2.hash(),
            "backup": null,
            "step": "BackupWritten",
        }
    });

    let normalize = |state: &serde_json::Value, flow: &serde_json::Value| {
        let state_bytes = serde_json::to_vec(state).unwrap();
        let flow_bytes = serde_json::to_vec(flow).unwrap();
        normalize_durable_state(&state_bytes, Some(&flow_bytes), spent.as_deref(), &ctx)
    };
    let baseline = normalize(&base_state, &base_flow);
    assert_eq!(baseline, normalize(&base_state, &base_flow));

    // 1. Same-presence mutations to `newest.prev` (different known doc and unknown hash).
    for (label, prev_hash) in [
        ("newest.prev known different doc", v1.hash()),
        ("newest.prev unknown hash", [0xaa; 32]),
    ] {
        let mut mutated = base_state.clone();
        mutated["newest"]["prev"] = serde_json::to_value(prev_hash).unwrap();
        assert_ne!(normalize(&mutated, &base_flow), baseline, "{label}");
    }

    // 2. Same-presence mutations to `signed_last` (different known doc and unknown hash).
    for (label, last_hash) in [
        ("signed_last known different doc", v2.hash()),
        ("signed_last unknown hash", [0xbb; 32]),
    ] {
        let mut mutated = base_state.clone();
        mutated["signed_last"] = serde_json::to_value(last_hash).unwrap();
        assert_ne!(normalize(&mutated, &base_flow), baseline, "{label}");
    }

    // 3. Same-length mutations to `bundle_parts` (epoch, cert hash, and entry order).
    {
        let mut parts = base_parts.clone();
        parts[0].last_epoch = 2;
        let mut mutated = base_state.clone();
        mutated["bundle_parts"] = serde_json::to_value(&parts).unwrap();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "bundle_parts last_epoch"
        );

        let mut parts = base_parts.clone();
        parts[0].cert[0] ^= 0xff;
        let mut mutated = base_state.clone();
        mutated["bundle_parts"] = serde_json::to_value(&parts).unwrap();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "bundle_parts cert hash"
        );

        let mut parts = base_parts;
        parts.swap(0, 1);
        let mut mutated = base_state.clone();
        mutated["bundle_parts"] = serde_json::to_value(&parts).unwrap();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "bundle_parts order"
        );
    }

    // 4. Same-length, same-app-ID mutations to `newest.doc` apps/epoch/settings, `removed`
    // distrust time, `clients`, and `revoking`.
    {
        let mut body = v3.body().clone();
        body.apps[0].cert[0] ^= 0xff;
        let doc = IdentityDoc::sign(&cell.world.key, body).unwrap();
        let mut mutated = base_state.clone();
        mutated["newest"]["doc"] = serde_json::to_value(doc.signed()).unwrap();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "newest.doc apps[0].cert"
        );

        let mut body = v3.body().clone();
        body.data_epoch += 1;
        let doc = IdentityDoc::sign(&cell.world.key, body).unwrap();
        let mut mutated = base_state.clone();
        mutated["newest"]["doc"] = serde_json::to_value(doc.signed()).unwrap();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "newest.doc data_epoch"
        );

        let mut body_a = v3.body().clone();
        body_a.removed.push(RemovedApp {
            app_id: [0xcc; 16],
            distrust_from: START_MS,
        });
        let mut body_b = body_a.clone();
        body_b.removed[0].distrust_from = START_MS + 1_000;
        let doc_a = IdentityDoc::sign(&cell.world.key, body_a).unwrap();
        let doc_b = IdentityDoc::sign(&cell.world.key, body_b).unwrap();
        let mut state_a = base_state.clone();
        let mut state_b = base_state.clone();
        state_a["newest"]["doc"] = serde_json::to_value(doc_a.signed()).unwrap();
        state_b["newest"]["doc"] = serde_json::to_value(doc_b.signed()).unwrap();
        assert_ne!(
            normalize(&state_a, &base_flow),
            normalize(&state_b, &base_flow),
            "newest.doc removed distrust_from"
        );

        let mut body_r1 = v3.body().clone();
        body_r1.renewed.push(RenewedCert {
            app_id: cert0.app_id(),
            cert: [0xdd; 32],
            until: None,
        });
        let mut body_r2 = body_r1.clone();
        body_r2.renewed[0].until = Some(START_MS + 1_000);
        let doc_r1 = IdentityDoc::sign(&cell.world.key, body_r1).unwrap();
        let doc_r2 = IdentityDoc::sign(&cell.world.key, body_r2).unwrap();
        let mut state_r1 = base_state.clone();
        let mut state_r2 = base_state.clone();
        state_r1["newest"]["doc"] = serde_json::to_value(doc_r1.signed()).unwrap();
        state_r2["newest"]["doc"] = serde_json::to_value(doc_r2.signed()).unwrap();
        assert_ne!(
            normalize(&state_r1, &base_flow),
            normalize(&state_r2, &base_flow),
            "newest.doc renewed until"
        );

        let mut mutated = base_state.clone();
        assert_eq!(mutated["clients"].as_array().unwrap().len(), 2);
        mutated["clients"][0]["client_id"] = "other.example".into();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "clients[0].client_id"
        );

        let mut mutated = base_state.clone();
        assert_eq!(mutated["revoking"].as_array().unwrap().len(), 1);
        mutated["revoking"][0]["distrust_from"] = (START_MS - 1_000).into();
        assert_ne!(
            normalize(&mutated, &base_flow),
            baseline,
            "revoking[0].distrust_from"
        );
    }

    // 5. Same-length, same-app-ID mutations to `certs` (permissions, scopes, expiry, issued_at).
    type CertMutation = (&'static str, fn(&mut AppCertBody));
    let cert_mutations: [CertMutation; 4] = [
        ("certs[0] permissions", |body| {
            body.permissions = vec!["lists.manage".into()];
        }),
        ("certs[0] scopes", |body| {
            body.scopes = vec!["notes".into()];
        }),
        ("certs[0] expires_at", |body| {
            body.expires_at -= 1_000;
        }),
        ("certs[0] issued_at", |body| {
            body.issued_at += 1_000;
        }),
    ];
    for (label, mutate_cert) in cert_mutations {
        let mut body = cert0.body().clone();
        mutate_cert(&mut body);
        let reissued = AppCert::issue(&cell.world.key, body).unwrap();
        let mut mutated_certs = certs.clone();
        mutated_certs[0] = reissued.signed().clone();
        let mut mutated = base_state.clone();
        mutated["certs"] = serde_json::to_value(&mutated_certs).unwrap();
        assert_ne!(normalize(&mutated, &base_flow), baseline, "{label}");
    }

    // 6. Same-presence/same-length mutations to `flow` and `alerts`.
    {
        let mut mutated_flow = base_flow.clone();
        mutated_flow["Deliver"]["prev"] = serde_json::to_value(v1.hash()).unwrap();
        assert_ne!(
            normalize(&base_state, &mutated_flow),
            baseline,
            "flow Deliver.prev"
        );

        let mut mutated = base_state.clone();
        assert_eq!(mutated["alerts"].as_array().unwrap().len(), 1);
        mutated["alerts"][0] = serde_json::to_value(Alert::RevocationPending {
            app_id: cell.a,
            at_dispatch: true,
        })
        .unwrap();
        assert_ne!(normalize(&mutated, &base_flow), baseline, "alerts[0]");
    }
}

#[tokio::test]
async fn test_restore_matrix_signed_matches_pending_across_base_kinds() {
    for kind in [Kind::Fresh, Kind::Own, Kind::OwnAhead, Kind::Other] {
        for (cond, call) in [
            (Cond::None, Call::Resume),
            (Cond::ServiceDown, Call::Resume),
            (Cond::HomeserverDown, Call::Resume),
            (Cond::None, Call::SetRecordMaxAge),
            (Cond::None, Call::DeclareProviderLoss),
            (Cond::Revocation, Call::Resume),
            (Cond::Revocation, Call::CompleteRemovals),
        ] {
            let got = run(kind, Stop::Signed, cond, call).await;
            let entry = format!("{kind:?} Pending {cond:?} {call:?}");
            let want = expected_row(EXPECTED, &entry).unwrap();
            assert_eq!(got, want, "{kind:?} Signed {cond:?} {call:?}");
        }
    }
}

#[tokio::test]
async fn test_restore_matrix_unverified_keeps_signed_bytes_and_refuses_mutations() {
    for kind in [Kind::Fresh, Kind::Own, Kind::OwnAhead, Kind::Other] {
        for (cond, call, delta) in [
            (Cond::None, Call::Resume, "+0/+0"),
            (Cond::ServiceDown, Call::Resume, "+0/+0"),
            (Cond::HomeserverDown, Call::Resume, "+0/+0"),
            (Cond::None, Call::SetRecordMaxAge, "+0/+0"),
            (Cond::None, Call::CloseAccount, "+0/+0"),
            (Cond::Revocation, Call::RunDue, "+1/+0"),
            (Cond::Revocation, Call::CompleteRemovals, "+0/+0"),
            (Cond::Revocation, Call::CloseAccount, "+0/+0"),
            (
                Cond::None,
                Call::DeclareProviderLoss,
                if matches!(kind, Kind::Own | Kind::OwnAhead) {
                    "+1/+0"
                } else {
                    "+0/+0"
                },
            ),
            (
                Cond::Revocation,
                Call::DeclareProviderLoss,
                if matches!(kind, Kind::Own | Kind::OwnAhead) {
                    "+2/+0"
                } else {
                    "+0/+0"
                },
            ),
        ] {
            let got = run(kind, Stop::Unverified, cond, call).await;
            let entry = format!("{kind:?} Pending {cond:?} {call:?}");
            let want = format!("{} signed={delta}", expected_row(EXPECTED, &entry).unwrap());
            assert_eq!(got, want, "{kind:?} Unverified {cond:?} {call:?}");
        }
    }
}

#[tokio::test]
async fn test_restore_matrix_own_ahead_owed_unconfirmed_converges_in_two_resumes() {
    let mut cell = build(Kind::OwnAhead, Stop::Owed, Cond::Unconfirmed)
        .await
        .unwrap();
    let first = cell.signer.resume().await;
    assert_eq!(
        cell.state(&first),
        expected_row(EXPECTED, "OwnAhead Owed Unconfirmed Resume").unwrap()
    );
    let second = cell.signer.resume().await;
    assert_eq!(
        cell.state(&second),
        "A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y ok"
    );
    let third = cell.signer.resume().await;
    assert_eq!(
        cell.state(&third),
        "A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y ok"
    );
}

#[tokio::test]
async fn test_restore_matrix_size_edge_own_and_own_ahead() {
    check_too_large(&[Kind::Own, Kind::OwnAhead]).await;
}

#[tokio::test]
async fn test_restore_matrix_size_edge_foreign_installs() {
    check_too_large(&[Kind::Fresh, Kind::Other]).await;
}
