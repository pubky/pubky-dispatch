//! Restores stopped at each point before the version naming the install has won, under each
//! condition, then resumed: one table of end states (Dispatch spec 4.3, 12.8; Dispatch wire
//! 3.13). Each cell builds its own world; the expected end states are kept below, and a cell
//! that can't be built is listed with the reason.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Each kind is named only by the test that walks it: a kind no test walks fails the build.
#![deny(dead_code)]

mod common;

use std::sync::Arc;

use common::*;
use pubky_dispatch_client::store::{Fault as StoreFault, FaultStore, MemoryStore, StateStore};
use pubky_dispatch_client::testing::{DISPATCH_ORIGIN, Fault as DispatchFault};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::keys::{AppKeys, IdentityKey};
use pubky_dispatch_core::records::{
    IDENTITY_PATH, IdentityBody, IdentityDoc, Limits, RemovedApp, SIGNER_BACKUP_PATH, SignerBackup,
    SignerRecords,
};
use pubky_dispatch_signer::{
    Alert, KeyRecoveryConfirmed, Signer, SignerError, SignerStatus, UserConfirmed,
};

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
    /// After its first commit, with the version restored at the size edge: the version
    /// naming the install can't be signed, as it would leave no room for a removal (Dispatch
    /// wire 3.3), while a purge makes room. With the install's own version in force nothing
    /// is owed; with another's, only a purge or a removal goes in the owed version's place.
    TooLarge,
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

#[derive(Clone, Copy, Debug)]
enum Call {
    Resume,
    /// `resume` until the end state stops changing, at most five times.
    ResumeAll,
    RunDue,
    CompleteRemovals,
    SetRecordMaxAge,
    DeclareProviderLoss,
    CloseAccount,
    ServeFullBundles,
}

const OTHER: [u8; 16] = [7; 16];
const TAKER: [u8; 16] = [9; 16];

fn confirmed() -> UserConfirmed {
    UserConfirmed::shown_and_confirmed()
}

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
/// digits of a record age limit and of a connect request limit (`0`: left as it is). Found once: every cell's
/// version restored has the same length.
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
    // The most removed apps whose delivery fits.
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
    if raised && !matches!(stop, Stop::Owed | Stop::TooLarge) {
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
    let mut held = world.dispatch.identity_doc().unwrap();
    if matches!(stop, Stop::TooLarge) {
        let edge = at_the_edge(&world, &held);
        world.dispatch.deliver_identity(&edge).unwrap();
        world
            .homeserver
            .set(IDENTITY_PATH, serde_json::to_vec(edge.signed()).unwrap());
        world.homeserver.set(
            SIGNER_BACKUP_PATH,
            backup(&world, &edge, Some(held.hash()), &[&a, &b], &[]),
        );
        if in_place {
            drop(first);
            hold_as_own(&world, &memory, &edge, Some(held.hash()));
            first = Signer::open(world.env(memory.clone()), world.keyring())
                .await
                .unwrap();
        }
        held = edge;
    }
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
        // The survey the takeover is confirmed for, read on the store the recovery is
        // pending on; the process stops after the takeover's commit.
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
            // A new store holds no revocation yet: one asked for now reads the Dispatch.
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
    // The own version's delivery is the first `PUT /identity`, after the replay with the
    // backup ahead.
    let after = usize::from(matches!(kind, Kind::OwnAhead));
    match stop {
        Stop::Owed | Stop::TooLarge => {}
        Stop::Signed => {
            // One commit at a time, until the flow holds the own version signed and not sent,
            // its backup owed once it wins.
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
                let doc: pubky_dispatch_core::sig::SignedDoc =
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
            // With the backup ahead, the replay goes through first, and the own version's
            // delivery, left unanswered, is refused when it is sent again.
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
    // At the size edge an erasure that runs deletes a record for each of thousands of removed
    // apps, minutes here. With its own version in force nothing is owed and nothing else is in
    // progress, so the erasure starts: the service fails its first read, after the gate. The
    // same restore over a pending recovery ends as that one, so it fails the same read.
    if matches!(
        (kind, stop, call),
        (
            Kind::Own | Kind::RecoveryOwn,
            Stop::TooLarge,
            Call::CloseAccount
        )
    ) {
        cell.world.dispatch.fail_next(DispatchFault::Unreachable {
            path: "/apps".into(),
            after: 0,
        });
    }
    let end = run_call(&mut cell, call).await;
    if !matches!(stop, Stop::Refused | Stop::Unverified | Stop::TooLarge) {
        return end;
    }
    // After a refusal for good, an answer that doesn't verify, or with a version that can't
    // be signed, the versions the call signed, then those three more `resume` calls sign:
    // none, whatever the call.
    let after = signed(&cell.world);
    for _ in 0..3 {
        let _ = cell.signer.resume().await;
    }
    let end = format!(
        "{end} signed=+{}/+{}",
        after - before,
        signed(&cell.world) - after
    );
    if !matches!(stop, Stop::TooLarge) {
        return end;
    }
    // Then the purge that makes room, which no owed version holds back.
    let purged = cell.signer.purge_removed(filler(0).app_id).await.map(drop);
    format!("{end} purge={}", cell.err(&purged))
}

async fn run_call(cell: &mut Cell, call: Call) -> String {
    match call {
        Call::Resume => {
            let result = cell.signer.resume().await;
            cell.state(&result)
        }
        Call::ResumeAll => {
            let mut last = String::new();
            for n in 1..=5 {
                let result = cell.signer.resume().await;
                let now = cell.state(&result);
                if now == last {
                    return format!("{now} after {}", n - 1);
                }
                last = now;
            }
            format!("{last} unsettled")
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

/// The end state of every cell that can be built: status (`S` signing, `A` alarm, `M:` managed
/// by), the saved flow (`-` for none, `/o` while the version naming the install is owed), then
/// the version and signer of the newest, the Dispatch's copy, the backup and the
/// published copy, relative to the version restored (`x`: removes the first app; `r`: the
/// backup revokes it), whether the Dispatch took that app's revocation, and the call's answer.
/// A cell refused for good, whose answer didn't verify, or whose version naming the install
/// can't be signed ends with `signed=+N/+M`: the versions the call signed, then those three
/// more `resume` calls signed, which must be none. The last of these then ends with
/// `purge=` and what a purge that makes room answers, which must not be `FlowInProgress`.
/// A cell that can't be built answers `skip:` and its reason, and has no entry. A backup taken
/// over a pending recovery has no entries of its own: it ends as the same restore with no
/// recovery pending. Nor has one from another copy of this install: it ends as one from
/// another install, `oth`, but for the ID in force, which is this one's from before, `src`.
const EXPECTED: &str = "
Fresh Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Owed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Fresh Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Owed None CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed None CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm Resume => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n ok
Fresh Owed Alarm ResumeAll => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n ok after 1
Fresh Owed Alarm RunDue => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm CompleteRemovals => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm SetRecordMaxAge => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm DeclareProviderLoss => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Alarm CloseAccount => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Fresh Owed Unconfirmed ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok after 1
Fresh Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Owed Unconfirmed CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed Unconfirmed CloseAccount => A fl=-/o new=0src disp=0src bk=0src pub=0src rev=y FlowInProgress
Fresh Owed ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Owed ServiceDown ResumeAll => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch after 1
Fresh Owed ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Owed ServiceDown CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed ServiceDown CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown Resume => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver
Fresh Owed HomeserverDown ResumeAll => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver after 1
Fresh Owed HomeserverDown RunDue => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n Homeserver
Fresh Owed HomeserverDown CompleteRemovals => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed HomeserverDown CloseAccount => S fl=-/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Owed Managed Resume => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n ok
Fresh Owed Managed ResumeAll => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n ok after 1
Fresh Owed Managed RunDue => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed CompleteRemovals => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed SetRecordMaxAge => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed DeclareProviderLoss => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Managed CloseAccount => M:tkr fl=- new=0src disp=1tkr bk=1tkr pub=0src rev=n NotNamed:tkr
Fresh Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Owed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Fresh Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Owed Revocation CompleteRemovals => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation SetRecordMaxAge => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation DeclareProviderLoss => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Owed Revocation CloseAccount => S fl=-/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Pending None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Fresh Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Pending None CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending None CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Pending ServiceDown ResumeAll => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch after 1
Fresh Pending ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Pending HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver after 1
Fresh Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Pending Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Fresh Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Pending Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=y FlowInProgress
Fresh Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Pending Revocation CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Lost None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Fresh Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Lost None CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost None CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown Resume => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n Dispatch
Fresh Lost ServiceDown ResumeAll => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n Dispatch after 1
Fresh Lost ServiceDown RunDue => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n Dispatch
Fresh Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Lost HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver after 1
Fresh Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0src pub=0src rev=n FlowInProgress
Fresh Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Lost Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Fresh Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Lost Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=y FlowInProgress
Fresh Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Fresh Lost Revocation CloseAccount => S fl=Deliver/o new=0src disp=1me bk=0srcr pub=0src rev=n FlowInProgress
Own Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Owed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Own Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Owed None CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed None CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm Resume => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n ok
Own Owed Alarm ResumeAll => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n ok after 1
Own Owed Alarm RunDue => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm CompleteRemovals => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm SetRecordMaxAge => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm DeclareProviderLoss => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Alarm CloseAccount => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Own Owed Unconfirmed ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok after 1
Own Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Owed Unconfirmed CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Unconfirmed CloseAccount => A fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Owed ServiceDown ResumeAll => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch after 1
Own Owed ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Owed ServiceDown CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed ServiceDown CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown Resume => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Owed HomeserverDown ResumeAll => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver after 1
Own Owed HomeserverDown RunDue => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Owed HomeserverDown CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed HomeserverDown CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Managed Resume => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n ok
Own Owed Managed ResumeAll => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n ok after 1
Own Owed Managed RunDue => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed CompleteRemovals => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed SetRecordMaxAge => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed DeclareProviderLoss => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Managed CloseAccount => M:tkr fl=- new=0me disp=1tkr bk=1tkr pub=0me rev=n NotNamed:tkr
Own Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Owed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Own Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Owed Revocation CompleteRemovals => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Owed Revocation SetRecordMaxAge => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Revocation DeclareProviderLoss => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Owed Revocation CloseAccount => S fl=-/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Pending None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Own Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Pending None CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
Own Pending None CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown ResumeAll => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch after 1
Own Pending ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Pending ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver after 1
Own Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Pending Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Own Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Pending Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Pending Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
Own Pending Revocation CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Lost None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Own Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Lost None CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost None SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
Own Lost None CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown Resume => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown ResumeAll => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch after 1
Own Lost ServiceDown RunDue => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=1me bk=0me pub=0me rev=n Dispatch
Own Lost ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver after 1
Own Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n Homeserver
Own Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Lost Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Own Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Lost Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=y FlowInProgress
Own Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
Own Lost Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
Own Lost Revocation CloseAccount => S fl=Deliver/o new=0me disp=1me bk=0me pub=0me rev=n FlowInProgress
OwnAhead Owed None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Owed None ResumeAll => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok after 1
OwnAhead Owed None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Owed None CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed None CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm Resume => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n ok
OwnAhead Owed Alarm ResumeAll => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n ok after 1
OwnAhead Owed Alarm RunDue => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm CompleteRemovals => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm SetRecordMaxAge => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm DeclareProviderLoss => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Alarm CloseAccount => A fl=-/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Unconfirmed Resume => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y Alarm
OwnAhead Owed Unconfirmed ResumeAll => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y ok after 2
OwnAhead Owed Unconfirmed RunDue => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y Alarm
OwnAhead Owed Unconfirmed CompleteRemovals => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Unconfirmed CloseAccount => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed ServiceDown Resume => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n Dispatch
OwnAhead Owed ServiceDown ResumeAll => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n Dispatch after 1
OwnAhead Owed ServiceDown RunDue => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n Dispatch
OwnAhead Owed ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown Resume => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Owed HomeserverDown ResumeAll => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver after 1
OwnAhead Owed HomeserverDown RunDue => S fl=-/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Owed HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Managed Resume => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n ok
OwnAhead Owed Managed ResumeAll => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n ok after 1
OwnAhead Owed Managed RunDue => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed CompleteRemovals => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed SetRecordMaxAge => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed DeclareProviderLoss => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Managed CloseAccount => M:tkr fl=- new=2tkr disp=2tkr bk=2tkr pub=0me rev=n NotNamed:tkr
OwnAhead Owed Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Owed Revocation ResumeAll => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok after 1
OwnAhead Owed Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Owed Revocation CompleteRemovals => A fl=-/o new=1me disp=0me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Owed Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Revocation DeclareProviderLoss => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Owed Revocation CloseAccount => S fl=Deliver/o new=1me disp=0me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Pending None ResumeAll => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok after 1
OwnAhead Pending None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Pending None CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok
OwnAhead Pending None CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown Resume => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown ResumeAll => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch after 1
OwnAhead Pending ServiceDown RunDue => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Pending ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown ResumeAll => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver after 1
OwnAhead Pending HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Pending HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Pending Revocation ResumeAll => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok after 1
OwnAhead Pending Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Pending Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Pending Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok
OwnAhead Pending Revocation CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Lost None ResumeAll => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok after 1
OwnAhead Lost None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Lost None CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok
OwnAhead Lost None CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown Resume => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown ResumeAll => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch after 1
OwnAhead Lost ServiceDown RunDue => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=2me bk=1me pub=0me rev=n Dispatch
OwnAhead Lost ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown ResumeAll => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver after 1
OwnAhead Lost HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Lost HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Lost Revocation ResumeAll => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok after 1
OwnAhead Lost Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Lost Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Lost Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok
OwnAhead Lost Revocation CloseAccount => S fl=Deliver/o new=1me disp=2me bk=1me pub=0me rev=n FlowInProgress
Other Owed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Owed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Other Owed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Owed None CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed None CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm Resume => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n ok
Other Owed Alarm ResumeAll => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n ok after 1
Other Owed Alarm RunDue => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm CompleteRemovals => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm SetRecordMaxAge => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm DeclareProviderLoss => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Alarm CloseAccount => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Unconfirmed Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok
Other Owed Unconfirmed ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=y ok after 1
Other Owed Unconfirmed RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Owed Unconfirmed CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed SetRecordMaxAge => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed DeclareProviderLoss => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Unconfirmed CloseAccount => A fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Owed ServiceDown ResumeAll => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch after 1
Other Owed ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Owed ServiceDown CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed ServiceDown CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown Resume => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver
Other Owed HomeserverDown ResumeAll => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver after 1
Other Owed HomeserverDown RunDue => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Homeserver
Other Owed HomeserverDown CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed HomeserverDown CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Managed Resume => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n ok
Other Owed Managed ResumeAll => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n ok after 1
Other Owed Managed RunDue => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed CompleteRemovals => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed SetRecordMaxAge => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed DeclareProviderLoss => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Managed CloseAccount => M:tkr fl=- new=0oth disp=1tkr bk=1tkr pub=-1src rev=n NotNamed:tkr
Other Owed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Owed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Other Owed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Owed Revocation CompleteRemovals => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Owed Revocation SetRecordMaxAge => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Revocation DeclareProviderLoss => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Owed Revocation CloseAccount => S fl=-/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Pending None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Other Pending None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Pending None CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending None CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Pending ServiceDown ResumeAll => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch after 1
Other Pending ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Pending ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Pending HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver after 1
Other Pending HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Pending HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Pending Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Other Pending Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Pending Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Pending Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Pending Revocation CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Lost None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Other Lost None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Lost None CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost None CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown Resume => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n Dispatch
Other Lost ServiceDown ResumeAll => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n Dispatch after 1
Other Lost ServiceDown RunDue => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n Dispatch
Other Lost ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Lost HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver after 1
Other Lost HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Lost HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Lost Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Other Lost Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Lost Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=y FlowInProgress
Other Lost Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Other Lost Revocation CloseAccount => S fl=Deliver/o new=0oth disp=1me bk=0oth pub=-1src rev=n FlowInProgress
Fresh Refused None Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused None ResumeAll => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok after 1 signed=+0/+0
Fresh Refused None RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused None CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused ServiceDown ResumeAll => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok after 1 signed=+0/+0
Fresh Refused ServiceDown RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused ServiceDown CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown Resume => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok signed=+0/+0
Fresh Refused HomeserverDown ResumeAll => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n ok after 1 signed=+0/+0
Fresh Refused HomeserverDown RunDue => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown CompleteRemovals => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused HomeserverDown CloseAccount => M:src fl=- new=0src disp=0src bk=0src pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation Resume => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n ok signed=+0/+0
Fresh Refused Revocation ResumeAll => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n ok after 1 signed=+0/+0
Fresh Refused Revocation RunDue => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation CompleteRemovals => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation SetRecordMaxAge => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation DeclareProviderLoss => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Fresh Refused Revocation CloseAccount => M:src fl=- new=0src disp=0src bk=0srcr pub=0src rev=n NotNamed:src signed=+0/+0
Own Refused None Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None ResumeAll => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok after 1 signed=+0/+0
Own Refused None RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused None SetRecordMaxAge => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+1/+0
Own Refused None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+1/+0
Own Refused None CloseAccount => Erased fl=- new=0me disp=- bk=0me pub=- rev=n ok signed=+0/+0
Own Refused ServiceDown Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown ResumeAll => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch after 1 signed=+0/+0
Own Refused ServiceDown RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown SetRecordMaxAge => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown DeclareProviderLoss => Recovering fl=Recover new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused ServiceDown CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Refused HomeserverDown Resume => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok signed=+0/+0
Own Refused HomeserverDown ResumeAll => S fl=- new=0me disp=0me bk=0me pub=0me rev=n ok after 1 signed=+0/+0
Own Refused HomeserverDown RunDue => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown CompleteRemovals => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown SetRecordMaxAge => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown DeclareProviderLoss => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused HomeserverDown CloseAccount => S fl=- new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Refused Revocation Resume => S fl=- new=0me disp=0me bk=0mer pub=0me rev=n ok signed=+0/+0
Own Refused Revocation ResumeAll => S fl=- new=0me disp=0me bk=0mer pub=0me rev=n ok after 1 signed=+0/+0
Own Refused Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Own Refused Revocation CompleteRemovals => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Own Refused Revocation SetRecordMaxAge => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok signed=+1/+0
Own Refused Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+2/+0
Own Refused Revocation CloseAccount => Erased fl=- new=0me disp=- bk=0me pub=- rev=n ok signed=+0/+0
OwnAhead Refused None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
OwnAhead Refused None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1 signed=+0/+0
OwnAhead Refused None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
OwnAhead Refused None CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n ok signed=+0/+0
OwnAhead Refused None SetRecordMaxAge => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok signed=+1/+0
OwnAhead Refused None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok signed=+1/+0
OwnAhead Refused None CloseAccount => Erased fl=- new=1me disp=- bk=1me pub=- rev=n ok signed=+0/+0
OwnAhead Refused ServiceDown Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown ResumeAll => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch after 1 signed=+0/+0
OwnAhead Refused ServiceDown RunDue => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown SetRecordMaxAge => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown DeclareProviderLoss => Recovering fl=Recover new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused ServiceDown CloseAccount => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Refused HomeserverDown Resume => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver after 1 signed=+0/+0
OwnAhead Refused HomeserverDown RunDue => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown CompleteRemovals => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown SetRecordMaxAge => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown DeclareProviderLoss => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused HomeserverDown CloseAccount => S fl=- new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Refused Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok signed=+0/+0
OwnAhead Refused Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1 signed=+0/+0
OwnAhead Refused Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+1/+0
OwnAhead Refused Revocation CompleteRemovals => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+1/+0
OwnAhead Refused Revocation SetRecordMaxAge => S fl=- new=3me disp=3me bk=3mer pub=3me rev=n ok signed=+1/+0
OwnAhead Refused Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok signed=+2/+0
OwnAhead Refused Revocation CloseAccount => Erased fl=- new=1me disp=- bk=1me pub=- rev=n ok signed=+0/+0
Other Refused None Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused None ResumeAll => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok after 1 signed=+0/+0
Other Refused None RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused None CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused ServiceDown ResumeAll => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok after 1 signed=+0/+0
Other Refused ServiceDown RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused ServiceDown CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused HomeserverDown ResumeAll => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok after 1 signed=+0/+0
Other Refused HomeserverDown RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused HomeserverDown CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation Resume => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok signed=+0/+0
Other Refused Revocation ResumeAll => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n ok after 1 signed=+0/+0
Other Refused Revocation RunDue => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation CompleteRemovals => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation SetRecordMaxAge => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation DeclareProviderLoss => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Other Refused Revocation CloseAccount => M:oth fl=- new=0oth disp=0oth bk=0oth pub=-1src rev=n NotNamed:oth signed=+0/+0
Fresh Unverified None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Fresh Unverified None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1 signed=+0/+0
Fresh Unverified None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Fresh Unverified None CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified None SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified None DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified None CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch signed=+0/+0
Fresh Unverified ServiceDown ResumeAll => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch after 1 signed=+0/+0
Fresh Unverified ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch signed=+0/+0
Fresh Unverified ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver signed=+0/+0
Fresh Unverified HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver after 1 signed=+0/+0
Fresh Unverified HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver signed=+0/+0
Fresh Unverified HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok signed=+0/+0
Fresh Unverified Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1 signed=+0/+0
Fresh Unverified Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Fresh Unverified Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=y FlowInProgress signed=+0/+0
Fresh Unverified Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0
Fresh Unverified Revocation CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress signed=+0/+0
Own Unverified None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Own Unverified None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1 signed=+0/+0
Own Unverified None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Own Unverified None CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified None SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+1/+0
Own Unverified None CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Unverified ServiceDown ResumeAll => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch after 1 signed=+0/+0
Own Unverified ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Unverified ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch signed=+0/+0
Own Unverified ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Unverified HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver after 1 signed=+0/+0
Own Unverified HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Unverified HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver signed=+0/+0
Own Unverified HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok signed=+0/+0
Own Unverified Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1 signed=+0/+0
Own Unverified Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Own Unverified Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress signed=+0/+0
Own Unverified Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
Own Unverified Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+2/+0
Own Unverified Revocation CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+0/+0
OwnAhead Unverified None ResumeAll => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok after 1 signed=+0/+0
OwnAhead Unverified None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok signed=+0/+0
OwnAhead Unverified None CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified None SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok signed=+1/+0
OwnAhead Unverified None CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified ServiceDown Resume => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Unverified ServiceDown ResumeAll => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch after 1 signed=+0/+0
OwnAhead Unverified ServiceDown RunDue => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Unverified ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch signed=+0/+0
OwnAhead Unverified ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Unverified HomeserverDown ResumeAll => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver after 1 signed=+0/+0
OwnAhead Unverified HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Unverified HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver signed=+0/+0
OwnAhead Unverified HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok signed=+0/+0
OwnAhead Unverified Revocation ResumeAll => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok after 1 signed=+0/+0
OwnAhead Unverified Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok signed=+1/+0
OwnAhead Unverified Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=y FlowInProgress signed=+0/+0
OwnAhead Unverified Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
OwnAhead Unverified Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok signed=+2/+0
OwnAhead Unverified Revocation CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress signed=+0/+0
Other Unverified None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Other Unverified None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1 signed=+0/+0
Other Unverified None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok signed=+0/+0
Other Unverified None CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified None CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch signed=+0/+0
Other Unverified ServiceDown ResumeAll => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch after 1 signed=+0/+0
Other Unverified ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch signed=+0/+0
Other Unverified ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver signed=+0/+0
Other Unverified HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver after 1 signed=+0/+0
Other Unverified HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver signed=+0/+0
Other Unverified HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok signed=+0/+0
Other Unverified Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1 signed=+0/+0
Other Unverified Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok signed=+1/+0
Other Unverified Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress signed=+0/+0
Other Unverified Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
Other Unverified Revocation CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress signed=+0/+0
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
Fresh Signed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Signed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Fresh Signed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Fresh Signed None CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed None SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed None DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed None CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed ServiceDown Resume => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Signed ServiceDown ResumeAll => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch after 1
Fresh Signed ServiceDown RunDue => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n Dispatch
Fresh Signed ServiceDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed ServiceDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed HomeserverDown Resume => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Signed HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver after 1
Fresh Signed HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0src pub=0src rev=n Homeserver
Fresh Signed HomeserverDown CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed HomeserverDown CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0src pub=0src rev=n FlowInProgress
Fresh Signed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Fresh Signed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Fresh Signed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Fresh Signed Revocation CompleteRemovals => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=y FlowInProgress
Fresh Signed Revocation SetRecordMaxAge => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Signed Revocation DeclareProviderLoss => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Fresh Signed Revocation CloseAccount => S fl=Deliver/o new=0src disp=0src bk=0srcr pub=0src rev=n FlowInProgress
Own Signed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Signed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Own Signed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Own Signed None CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed None SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed None DeclareProviderLoss => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
Own Signed None CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed ServiceDown Resume => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Signed ServiceDown ResumeAll => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch after 1
Own Signed ServiceDown RunDue => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Signed ServiceDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=0me disp=0me bk=0me pub=0me rev=n Dispatch
Own Signed ServiceDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed HomeserverDown Resume => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Signed HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver after 1
Own Signed HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0me pub=0me rev=n Homeserver
Own Signed HomeserverDown CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n Homeserver
Own Signed HomeserverDown CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Own Signed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Own Signed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Own Signed Revocation CompleteRemovals => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=y FlowInProgress
Own Signed Revocation SetRecordMaxAge => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
Own Signed Revocation DeclareProviderLoss => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
Own Signed Revocation CloseAccount => S fl=Deliver/o new=0me disp=0me bk=0me pub=0me rev=n FlowInProgress
OwnAhead Signed None Resume => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Signed None ResumeAll => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok after 1
OwnAhead Signed None RunDue => S fl=- new=2me disp=2me bk=2me pub=2me rev=n ok
OwnAhead Signed None CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed None SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed None DeclareProviderLoss => S fl=- new=3me disp=3me bk=3me pub=3me rev=n ok
OwnAhead Signed None CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed ServiceDown Resume => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Signed ServiceDown ResumeAll => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch after 1
OwnAhead Signed ServiceDown RunDue => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Signed ServiceDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed ServiceDown DeclareProviderLoss => Recovering fl=Recover/o new=1me disp=1me bk=1me pub=0me rev=n Dispatch
OwnAhead Signed ServiceDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed HomeserverDown Resume => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Signed HomeserverDown ResumeAll => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver after 1
OwnAhead Signed HomeserverDown RunDue => S fl=- new=2me disp=2me bk=1me pub=0me rev=n Homeserver
OwnAhead Signed HomeserverDown CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n Homeserver
OwnAhead Signed HomeserverDown CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed Revocation Resume => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok
OwnAhead Signed Revocation ResumeAll => S fl=- new=2me disp=2me bk=2mer pub=2me rev=n ok after 1
OwnAhead Signed Revocation RunDue => S fl=- new=3mex disp=3mex bk=3mexr pub=3mex rev=y ok
OwnAhead Signed Revocation CompleteRemovals => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=y FlowInProgress
OwnAhead Signed Revocation SetRecordMaxAge => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
OwnAhead Signed Revocation DeclareProviderLoss => S fl=- new=4mex disp=4mex bk=4mexr pub=4mex rev=y ok
OwnAhead Signed Revocation CloseAccount => S fl=Deliver/o new=1me disp=1me bk=1me pub=0me rev=n FlowInProgress
Other Signed None Resume => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Signed None ResumeAll => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok after 1
Other Signed None RunDue => S fl=- new=1me disp=1me bk=1me pub=1me rev=n ok
Other Signed None CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed None SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed None DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed None CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed ServiceDown Resume => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Signed ServiceDown ResumeAll => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch after 1
Other Signed ServiceDown RunDue => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n Dispatch
Other Signed ServiceDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed ServiceDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed ServiceDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed ServiceDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed HomeserverDown Resume => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Signed HomeserverDown ResumeAll => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver after 1
Other Signed HomeserverDown RunDue => S fl=- new=1me disp=1me bk=0oth pub=-1src rev=n Homeserver
Other Signed HomeserverDown CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed HomeserverDown SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed HomeserverDown DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed HomeserverDown CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed Revocation Resume => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok
Other Signed Revocation ResumeAll => S fl=- new=1me disp=1me bk=1mer pub=1me rev=n ok after 1
Other Signed Revocation RunDue => S fl=- new=2mex disp=2mex bk=2mexr pub=2mex rev=y ok
Other Signed Revocation CompleteRemovals => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=y FlowInProgress
Other Signed Revocation SetRecordMaxAge => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed Revocation DeclareProviderLoss => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
Other Signed Revocation CloseAccount => S fl=Deliver/o new=0oth disp=0oth bk=0oth pub=-1src rev=n FlowInProgress
";

/// Run every cell of `kind`, check each end against `EXPECTED`, and check that every entry
/// `kind` ends as was matched by a cell that ran.
async fn walk(kind: Kind) {
    // A backup taken over a pending recovery ends as the same restore with no recovery
    // pending: the recovery leaves nothing behind (Dispatch spec 12.8).
    let same_as = match kind {
        Kind::RecoveryOwn => "Own".to_owned(),
        Kind::RecoveryFresh => "Fresh".to_owned(),
        Kind::Behind => "Other".to_owned(),
        other => format!("{other:?}"),
    };
    let mut unmatched: std::collections::BTreeSet<&str> = EXPECTED
        .lines()
        .filter_map(|line| line.split_once(" => "))
        .map(|(cell, _)| cell)
        .filter(|cell| cell.split(' ').next() == Some(same_as.as_str()))
        .collect();
    let mut differ = Vec::new();
    for stop in [
        Stop::Owed,
        Stop::Signed,
        Stop::Pending,
        Stop::Lost,
        Stop::Refused,
        Stop::Unverified,
        Stop::TooLarge,
    ] {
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
                Call::ResumeAll,
                Call::RunDue,
                Call::CompleteRemovals,
                Call::SetRecordMaxAge,
                Call::DeclareProviderLoss,
                Call::CloseAccount,
                Call::ServeFullBundles,
            ] {
                // A version at the size edge takes seconds to sign and check here, so that
                // stop runs under the conditions and calls that tell its end apart: none, a
                // pending revocation and the Homeserver down, with `resume`, the removals, a
                // declaration, closing the account and answering full-bundle requests; the
                // purge after each is the call that makes room.
                // Answering full bundles is asked only at the size edge, where a step could
                // go in the owed version's place.
                if matches!(call, Call::ServeFullBundles) && !matches!(stop, Stop::TooLarge) {
                    continue;
                }
                if matches!(stop, Stop::TooLarge)
                    && !(matches!(cond, Cond::None | Cond::Revocation | Cond::HomeserverDown)
                        && matches!(
                            call,
                            Call::Resume
                                | Call::CompleteRemovals
                                | Call::DeclareProviderLoss
                                | Call::CloseAccount
                                | Call::ServeFullBundles
                        ))
                {
                    continue;
                }
                let name = format!("{kind:?} {stop:?} {cond:?} {call:?}");
                let got = run(kind, stop, cond, call).await;
                let entry = format!("{same_as} {stop:?} {cond:?} {call:?}");
                unmatched.remove(entry.as_str());
                let want = EXPECTED
                    .lines()
                    .filter_map(|line| line.split_once(" => "))
                    .find(|(cell, _)| *cell == entry)
                    .map(|(_, end)| match kind {
                        Kind::Behind => end.replace("oth", "src"),
                        _ => end.to_owned(),
                    });
                // With the backup ahead, the version it holds is delivered by a later
                // `resume` when the call didn't: a replay, signed before the restore.
                let replayed = matches!((kind, stop), (Kind::OwnAhead, Stop::TooLarge));
                if matches!(stop, Stop::Refused | Stop::Unverified | Stop::TooLarge)
                    && !got.starts_with("skip: ")
                    && !got.contains("/+0")
                    && !(replayed && got.contains("/+1"))
                {
                    differ.push(format!("{name}: a resume signed again: {got}"));
                }
                if got.ends_with("purge=FlowInProgress") {
                    differ.push(format!("{name}: room can't be made: {got}"));
                }
                // Another install's version in force at the size edge: only a step that
                // makes room goes in the owed version's place; closing the account and
                // answering full bundles are refused, and nothing is sent.
                let foreign = matches!(
                    kind,
                    Kind::Fresh | Kind::RecoveryFresh | Kind::Other | Kind::Behind
                );
                if matches!(stop, Stop::TooLarge)
                    && foreign
                    && matches!(call, Call::CloseAccount | Call::ServeFullBundles)
                    && !(got.contains(" FlowInProgress signed=+0/+0 "))
                {
                    differ.push(format!("{name}: ran in the owed version's place: {got}"));
                }
                let skipped = want.is_none() && got.starts_with("skip: ");
                if !skipped && want.as_deref() != Some(got.as_str()) {
                    differ.push(format!("{name}: want {want:?}, got {got}"));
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
async fn test_restore_matrix_behind_another_copy() {
    walk(Kind::Behind).await;
}

#[tokio::test]
async fn test_restore_matrix_recovery_own() {
    walk(Kind::RecoveryOwn).await;
}

#[tokio::test]
async fn test_restore_matrix_recovery_fresh() {
    walk(Kind::RecoveryFresh).await;
}
