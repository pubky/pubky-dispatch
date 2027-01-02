//! Moving finished records to history files (Dispatch spec 10.4 "Moving records", "Left-over
//! files").

use std::collections::BTreeSet;

use pubky_dispatch_core::http::{NoticeReason, RecoveryNotice};

use super::movable::{all_movable, movable};
use super::*;
use crate::app::records::{SeenMark, seen_key};
use crate::app::state::encode;
use crate::app::{
    Finished, HistoryHomeserver, HomeserverReader, HomeserverWriter, Movable, SharedRecord,
};
use crate::error::StoreError;
use crate::testing::TestHomeserver;
use crate::transport::BoxFuture;

/// The 30 days a kept batch may be sent again in, and the clock tolerance twice.
pub(super) const MOVE_AFTER: u64 = 30 * DAY_MS + 2 * CLOCK_TOLERANCE_MS;

/// More than fit two history files, by natural key.
pub(super) const RECORDS: [&str; 10] = ["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"];

/// A value of which four fill a history file.
pub(super) fn big(id: &str) -> Vec<u8> {
    value(&[id, &"x".repeat(60_000)])
}

async fn put(s: &Setup, app: &mut App, natural: &str) {
    put_value(s, app, natural, &big(natural)).await;
}

pub(super) async fn put_value(s: &Setup, app: &mut App, natural: &str, value: &[u8]) {
    app.put_record(&s.target(natural), value, vec![])
        .await
        .unwrap();
    // The next one is later by the service's clock.
    s.w.clock.advance_ms(1);
}

pub(super) async fn held(s: &Setup, app: &App, natural: &str) -> Option<SharedRecord> {
    let key = app.record_key(&s.target(natural)).unwrap();
    app.shared_record(&key).await.unwrap()
}

/// [`RECORDS`] at the versions the app holds, over since `since_ms`.
pub(super) async fn finished_since(s: &Setup, app: &App, since_ms: u64) -> Vec<Finished> {
    finished_of(s, app, &RECORDS, since_ms).await
}

pub(super) async fn finished_of(
    s: &Setup,
    app: &App,
    records: &[&str],
    since_ms: u64,
) -> Vec<Finished> {
    let mut finished = Vec::new();
    for natural in records {
        if let Some(record) = held(s, app, natural).await {
            finished.push(Finished {
                key: record.key,
                version: record.version,
                since_ms,
            });
        }
    }
    finished
}

pub(super) async fn move_all(s: &Setup, app: &mut App) -> usize {
    let mut run = HistoryRun::moving(finished_since(s, app, 0).await);
    finish(s, app, &mut run).await
}

pub(super) fn live_at_dispatch(s: &Setup, app: &App, natural: &str) -> bool {
    let key = app.record_key(&s.target(natural)).unwrap();
    s.w.dispatch
        .record(&key)
        .is_some_and(|held| !held.state.deleted)
}

pub(super) fn paths(s: &Setup, kind: StoredKind) -> Vec<String> {
    s.w.homeserver
        .paths(&s.w.alice.public(), &kind.folder(FOLDER))
}

/// An app that never saw a record move finds every one, at the Dispatch or in a history file the
/// index lists: those it found in a file.
pub(super) async fn found_in_files(s: &Setup, name: &str) -> BTreeSet<&'static str> {
    let mut app = joined(s, name).await;
    found_by(s, &mut app, &RECORDS, big).await
}

/// As [`found_in_files`], for `app` and the records whose values `value` makes.
pub(super) async fn found_by(
    s: &Setup,
    app: &mut App,
    records: &[&'static str],
    value: fn(&str) -> Vec<u8>,
) -> BTreeSet<&'static str> {
    app.list_collection(&items()).await.unwrap();
    app.read_record(&history()).await.unwrap();
    background(s, app).await;
    let mut filed = BTreeSet::new();
    for natural in records.iter().copied() {
        if live_at_dispatch(s, app, natural) {
            let record = held(s, app, natural).await.unwrap();
            assert_eq!(record.content.value(), Some(value(natural).as_slice()));
        } else {
            let found = look_up(s, app, &[natural]).await;
            let [Found::Values(values)] = &found[..] else {
                panic!("{natural}: {found:?}");
            };
            // Two apps that moved at once can each have written a file with it.
            assert!(!values.is_empty() && values.iter().all(|v| *v == value(natural)));
            filed.insert(natural);
        }
    }
    filed
}

/// Nothing is left at the Homeserver but one index and the files it lists.
pub(super) fn assert_no_left_overs(s: &Setup, files: usize) {
    assert_eq!(paths(s, StoredKind::Root).len(), 1);
    assert_eq!(paths(s, StoredKind::Page).len(), 1);
    assert_eq!(paths(s, StoredKind::File).len(), files);
}

/// A device with [`RECORDS`], whose last write lies long enough back.
pub(super) async fn with_finished_records() -> (Setup, App) {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put(&s, &mut phone, natural).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    (s, phone)
}

/// Whole files only, the oldest records first, each record deleted once its file is listed.
#[tokio::test]
async fn test_history_moves_the_finished_records_that_fill_files() {
    let (s, mut phone) = with_finished_records().await;
    let mut tablet = joined(&s, "tablet").await;
    tablet.list_collection(&items()).await.unwrap();
    move_all(&s, &mut phone).await;
    let moved_ones = BTreeSet::from_iter(RECORDS[..8].iter().copied());
    assert_eq!(found_in_files(&s, "new").await, moved_ones);
    assert_no_left_overs(&s, 2);
    // The app that moved them looks them up like any other, and keeps nothing of them.
    for natural in &RECORDS[..8] {
        assert!(held(&s, &phone, natural).await.is_none(), "{natural}");
        assert_eq!(
            look_up(&s, &phone, &[natural]).await,
            [Found::Values(vec![big(natural)])]
        );
    }
    assert!(phone.reader().scan_raw("histn").await.unwrap().is_empty());
    // So does one that held a copy, once it read the deletes and the files.
    tablet.receive(None).await.unwrap();
    background(&s, &mut tablet).await;
    for natural in &RECORDS[..8] {
        assert!(held(&s, &tablet, natural).await.is_none(), "{natural}");
    }
    assert!(tablet.flagged_writes().await.unwrap().is_empty());
    // Two records fill no file.
    let written = s.w.dispatch.applied().len();
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert_eq!(s.w.dispatch.applied().len(), written);
}

/// A run that only reads moves nothing.
#[tokio::test]
async fn test_history_moves_nothing_in_a_reading_run() {
    let (s, mut phone) = with_finished_records().await;
    assert_eq!(background(&s, &mut phone).await, 0);
    assert!(found_in_files(&s, "new").await.is_empty());
}

/// Every delete names the version whose value is in the file and the time from which it may go,
/// and each after the first batch the history record that lists the file.
#[tokio::test]
async fn test_history_deletes_a_moved_record_on_its_version_time_and_index() {
    let (s, mut phone) = with_finished_records().await;
    let mut expected = Vec::new();
    for natural in RECORDS {
        let record = held(&s, &phone, natural).await.unwrap();
        let start = record.written_at_ms.unwrap() + MOVE_AFTER;
        expected.push((record.key, (record.version, start)));
    }
    let expected = std::collections::BTreeMap::from_iter(expected);
    let history_key = phone.record_key(&history()).unwrap();
    let before = s.w.dispatch.applied().len();
    move_all(&s, &mut phone).await;
    let (mut deletes, mut listed) = (0, 0);
    for op in &s.w.dispatch.applied()[before..] {
        let body = op.body();
        let OpKind::RecordPut(put) = &body.kind else {
            continue;
        };
        if put.key == history_key {
            continue;
        }
        assert!(put.value_sealed.looks_like_delete());
        let (version, start) = expected[&put.key];
        assert_eq!(put.expected_version, version);
        assert!(body.conditions.contains(&Condition::ServerTimeIn {
            start: Some(start),
            end: None,
        }));
        deletes += 1;
        listed += usize::from(
            body.conditions
                .iter()
                .any(|c| matches!(c, Condition::RecordVersion { key, .. } if *key == history_key)),
        );
    }
    // Four go in the batch that lists each file.
    assert_eq!((deletes, listed), (8, 0));
}

#[tokio::test]
async fn test_history_waits_30_days_after_the_last_write_and_the_end() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put(&s, &mut phone, natural).await;
    }
    let first = held(&s, &phone, "r0").await.unwrap().written_at_ms.unwrap();
    let last = held(&s, &phone, "r9").await.unwrap().written_at_ms.unwrap();
    let ended = last + DAY_MS;
    for (now, since_ms, moves) in [
        (first + MOVE_AFTER - 1, 0, false),
        (ended + MOVE_AFTER - 1, ended, false),
        (ended + MOVE_AFTER, ended, true),
    ] {
        s.w.clock.set_ms(now);
        phone.receive(None).await.unwrap();
        let mut run = HistoryRun::moving(finished_since(&s, &phone, since_ms).await);
        let tasks = finish(&s, &mut phone, &mut run).await;
        assert_eq!(tasks > 0, moves, "{now} {since_ms}");
    }
    assert_eq!(found_in_files(&s, "new").await.len(), 8);
}

/// What the app can't be sure is the record's last word stays at the Dispatch.
#[tokio::test]
async fn test_history_leaves_a_record_with_something_open_about_it() {
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Case {
        Divergent,
        Flagged,
    }
    for case in [Case::Divergent, Case::Flagged] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut finished = finished_since(&s, &phone, 0).await;
        let key = phone.record_key(&s.target("r0")).unwrap();
        match case {
            Case::Divergent => {
                s.w.dispatch
                    .make_divergent(app_keys("tablet").app_id_bytes(), key, [1; 32])
                    .unwrap();
                phone.receive(None).await.unwrap();
            }
            Case::Flagged => {
                // Another app's write drops what this one has seen of the record.
                let mut tablet = joined(&s, "tablet").await;
                let dropped = value(&["other"]);
                let target = s.target("r0");
                tablet.put_record(&target, &dropped, vec![]).await.unwrap();
                s.w.clock.advance_ms(MOVE_AFTER);
                phone.receive(None).await.unwrap();
                assert!(held(&s, &phone, "r0").await.unwrap().flagged);
                finished = finished_since(&s, &phone, 0).await;
            }
        }
        let mut others = RECORDS.to_vec();
        others.remove(0);
        assert_eq!(movable(&s, &phone).await, others, "{case:?}");
        let mut run = HistoryRun::moving(finished);
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let answer = task.run(s.w.homeserver.as_ref()).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        assert!(live_at_dispatch(&s, &phone, "r0"), "{case:?}");
        assert_eq!(moved(&s, &phone, "r0").await, Moved::NotListed, "{case:?}");
        assert!(!live_at_dispatch(&s, &phone, "r1"), "{case:?}");
    }
}

/// While a write may still be answered, the app asks for nothing and moves nothing. The record it
/// was of then waits anew.
#[tokio::test]
async fn test_history_moves_nothing_behind_an_unanswered_batch() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: "/ops".into(),
        after: 0,
    });
    let written = phone.put_record(&s.target("r0"), &big("r0"), vec![]).await;
    assert!(written.unwrap_err().kept_batch().is_some());
    assert!(movable(&s, &phone).await.is_empty());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    phone.receive(None).await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS[1..]);
    move_all(&s, &mut phone).await;
    assert!(live_at_dispatch(&s, &phone, "r0"));
    assert_eq!(moved(&s, &phone, "r0").await, Moved::NotListed);
    assert!(!live_at_dispatch(&s, &phone, "r1"));
}

/// Nor while the effect of a message may still be answered: it may be about a record that would
/// move.
#[tokio::test]
async fn test_history_moves_nothing_beside_an_unanswered_effect() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let shop = s.peer.apps()[0].cert.app_id();
    let (body, to) = (json!({ "text": "hello" }), [phone.app_id()]);
    let sent = s
        .peer
        .send_to(&s.w.dispatch, shop, "sample.note", body, &to);
    sent.unwrap();
    // It waits for a new look at its sender, after 30 days.
    phone.receive(None).await.unwrap();
    s.w.dispatch.fail_next(Fault::Unanswered {
        path: "/ops".into(),
        after: 0,
    });
    assert!(phone.receive_and_look_up(None).await.is_err());
    assert!(phone.state.feed.pending_effect().is_some());
    assert!(movable(&s, &phone).await.is_empty());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    phone.receive(None).await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS);
    move_all(&s, &mut phone).await;
    assert!(!live_at_dispatch(&s, &phone, "r0"));
}

/// While the service has the app recover first, there is nothing to judge, and a run asks for
/// nothing. Once the app has followed its provider, the records move.
#[tokio::test]
async fn test_history_moves_nothing_while_the_app_may_not_write() {
    let (s, mut phone) = Box::pin(with_finished_records()).await;
    let notice = RecoveryNotice {
        generation: 1,
        reason: NoticeReason::Behind,
        permanent: false,
    };
    s.w.dispatch.fail_next(Fault::Error {
        path: "/feed".into(),
        code: ErrorCode::RecoveryRequired,
        current: notice.to_current(),
    });
    assert!(phone.receive(None).await.unwrap().stopped);
    assert!(movable(&s, &phone).await.is_empty());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert!(live_at_dispatch(&s, &phone, "r0"));
    phone.follow_provider().await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS);
    move_all(&s, &mut phone).await;
    assert!(!live_at_dispatch(&s, &phone, "r0"));
}

/// From now on the Dispatch refuses a write that needs more storage, until deletes make room.
fn fill_storage(s: &Setup) {
    let mut dispatch = s.w.dispatch.lock();
    let values = dispatch.shared.records.values();
    let stored = values.map(|record| record.value_bytes).sum();
    dispatch.ops_limits.record_quota_bytes = stored;
}

/// An account at its storage quota gets room from a move: the history record goes with the first
/// deletes. Also where that batch didn't get through at once.
#[tokio::test]
async fn test_history_move_makes_room_at_the_storage_quota() {
    for cut_off in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        fill_storage(&s);
        let (target, more) = (s.target("more"), big("more"));
        let refused = phone.put_record(&target, &more, vec![]).await;
        assert_eq!(refused.unwrap_err().code(), Some(ErrorCode::QuotaExceeded));
        assert!(phone.kept_batches().await.unwrap().is_empty());
        if cut_off {
            s.w.dispatch.fail_next(Fault::Unreachable {
                path: "/ops".into(),
                after: 0,
            });
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
            assert!(error.kept_batch().is_some());
            assert!(RECORDS.iter().all(|r| live_at_dispatch(&s, &phone, r)));
            phone.receive(None).await.unwrap();
        }
        move_all(&s, &mut phone).await;
        phone.put_record(&target, &more, vec![]).await.unwrap();
        let filed = BTreeSet::from_iter(RECORDS[..8].iter().copied());
        assert_eq!(found_in_files(&s, "new").await, filed, "{cut_off}");
    }
}

/// Also where the first move finds an index at the Homeserver that no history record names: the
/// first deletes go with the record that names the joined one. By either limit of the account.
#[tokio::test]
async fn test_history_first_move_makes_room_beside_an_index_left_there() {
    for by_keys in [false, true] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let left = put_file(&s, &phone, &[("old", &["1"])]);
        put_index(&s, &phone, std::slice::from_ref(&left));
        if by_keys {
            let live = RECORDS.len() as u64;
            s.w.dispatch.lock().ops_limits.max_record_keys = live;
        } else {
            fill_storage(&s);
        }
        move_all(&s, &mut phone).await;
        let filed = BTreeSet::from_iter(RECORDS[..8].iter().copied());
        assert_eq!(found_in_files(&s, "new").await, filed, "{by_keys}");
        let listed = Moved::Listed(vec![left.name]);
        assert_eq!(moved(&s, &phone, "old").await, listed, "{by_keys}");
    }
}

/// An app with the whole scope moves the records of a sub-scope before their history has a record,
/// also where no certificate names the sub-scope.
#[tokio::test]
async fn test_history_of_a_sub_scope_begins_with_its_records() {
    let fixed = Policy::new("sample-a", &["sample-a"]);
    let items = Collection::with_sub_scopes("sample.items", fixed.clone());
    let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
    let s = with_history();
    *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories]);
    let mut phone = joined(&s, "phone").await;
    let member = items.sub_scope("shop").unwrap();
    for natural in RECORDS {
        let target = RecordTarget::new(member.clone(), natural.as_bytes());
        let value = big(natural);
        phone.put_record(&target, &value, vec![]).await.unwrap();
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    let movable = all_movable(&phone, &[&items.name], &Default::default()).await;
    let finished: Vec<_> = movable.iter().map(finished_now).collect();
    assert_eq!(finished.len(), RECORDS.len());
    let mut run = HistoryRun::moving(finished.clone());
    finish(&s, &mut phone, &mut run).await;
    let folder = s.protocol.history_of("", &member.policy).unwrap().folder;
    let files = StoredKind::File.folder(&folder);
    let files = s.w.homeserver.paths(&s.w.alice.public(), &files);
    assert_eq!(files.len(), 2);
    for (at, record) in finished.iter().enumerate() {
        let of = phone.moved(&member.name, &member.policy, &record.key, 0);
        let listed = matches!(of.await.unwrap(), Moved::Listed(_));
        assert_eq!(listed, at < 8);
    }
}

pub(super) fn finished_now(movable: &Movable) -> Finished {
    Finished {
        key: movable.record.key,
        version: movable.record.version,
        since_ms: 0,
    }
}

/// A finished record of a collection whose history the protocol can't have holds up no others. The
/// run says so once those have moved.
#[tokio::test]
async fn test_history_moves_beside_a_collection_that_can_have_no_history() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-a", "sample-b"]);
    let other = Collection::new("sample.other", policy);
    *s.protocol.collections.lock().unwrap() =
        Some(vec![other.clone(), items(), history().collection]);
    s.protocol.has_history.store(false, SeqCst);
    let mut phone = joined(&s, "phone").await;
    let target = RecordTarget::new(other.clone(), b"o");
    let live = phone.put_record(&target, &value(&["o"]), vec![]).await;
    live.unwrap();
    for natural in RECORDS {
        put(&s, &mut phone, natural).await;
    }
    s.protocol.has_history.store(true, SeqCst);
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    let names = [other.name.as_str(), "sample.items"];
    let movable = all_movable(&phone, &names, &Default::default()).await;
    assert_eq!(movable.len(), RECORDS.len());
    let key = phone.record_key(&target).unwrap();
    let record = phone.shared_record(&key).await.unwrap().unwrap();
    let mut finished = finished_since(&s, &phone, 0).await;
    finished.push(Finished {
        key,
        version: record.version,
        since_ms: 0,
    });
    let mut run = HistoryRun::moving(finished);
    let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
    assert!(matches!(error, AppError::Refused(Refusal::Usage(_))));
    assert_no_left_overs(&s, 2);
}

/// An app whose certificate may not write or delete the records, or may not create the history
/// record, moves nothing, and nobody moves records of a permanent policy.
#[tokio::test]
async fn test_history_moves_only_what_the_app_may_delete_and_list() {
    for (writes, deletes, creates, permanent) in [
        ("sample-a", "sample-update", "sample-a", false),
        ("sample-update", "sample-a", "sample-a", false),
        ("sample-a", "sample-a", "sample-update", false),
        ("sample-a", "sample-a", "sample-a", true),
        ("sample-a", "sample-a", "sample-a", false),
    ] {
        let s = with_history();
        let policy = Policy::new("sample-a", &[writes]);
        let history = Policy::new("sample-a", &[writes]).with_create_scope(creates);
        let history = history.permanent(None);
        let history = Collection::new("sample.history", history);
        let policy = if permanent {
            policy.permanent(Some(1))
        } else {
            policy.with_delete_scope(deletes)
        };
        let items = Collection::new("sample.items", policy);
        *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), history]);
        let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
        let mut phone = joined(&s, "phone").await;
        for natural in RECORDS {
            let target = RecordTarget::new(items.clone(), natural.as_bytes());
            let value = big(natural);
            writer.put_record(&target, &value, vec![]).await.unwrap();
        }
        s.w.clock.advance_ms(MOVE_AFTER);
        phone.receive(None).await.unwrap();
        let mut finished = Vec::new();
        for record in phone.records_of(&items.name).await.unwrap() {
            finished.push(Finished {
                key: record.key,
                version: record.version,
                since_ms: 0,
            });
        }
        assert_eq!(finished.len(), RECORDS.len());
        let movable = all_movable(&phone, &[&items.name], &Default::default()).await;
        let mut run = HistoryRun::moving(finished);
        let tasks = finish(&s, &mut phone, &mut run).await;
        let scoped = [writes, deletes, creates] == ["sample-a"; 3];
        let may = scoped && !permanent;
        assert_eq!(movable.len(), if may { RECORDS.len() } else { 0 });
        assert_eq!(tasks > 0, may, "{writes} {deletes} {creates} {permanent}");
        assert_eq!(!paths(&s, StoredKind::File).is_empty(), may);
    }
}

/// The user's Homeserver, which stops answering after so many writes and deletes, refuses to take
/// files of a kind, or gives back other bytes than were written.
pub(super) struct Failing<'a> {
    inner: &'a TestHomeserver,
    pub(super) left: std::sync::atomic::AtomicUsize,
    changes: Option<StoredKind>,
    pub(super) refuses: Option<(StoredKind, TransportError)>,
}

impl<'a> Failing<'a> {
    pub(super) fn after(inner: &'a TestHomeserver, writes: usize) -> Self {
        Self {
            inner,
            left: std::sync::atomic::AtomicUsize::new(writes),
            changes: None,
            refuses: None,
        }
    }

    fn goes_on(&self) -> bool {
        let left = self.left.load(SeqCst);
        self.left.store(left.saturating_sub(1), SeqCst);
        left > 0
    }

    fn stopped<'b, T: Send + 'b>() -> BoxFuture<'b, Result<T, TransportError>> {
        Box::pin(async { Err(TransportError::Connect("stopped".into())) })
    }
}

impl HomeserverReader for Failing<'_> {
    fn get(
        &self,
        identity: [u8; 32],
        path: String,
        limit_ms: Option<u64>,
    ) -> BoxFuture<'_, Result<Option<Vec<u8>>, TransportError>> {
        if self.left.load(SeqCst) == 0 {
            return Self::stopped();
        }
        let changed = self
            .changes
            .is_some_and(|kind| path.starts_with(&kind.folder(FOLDER)));
        let read = self.inner.get(identity, path, limit_ms);
        Box::pin(async move {
            read.await.map(|bytes| {
                bytes.map(|mut bytes| {
                    if changed {
                        bytes.push(b' ');
                    }
                    bytes
                })
            })
        })
    }
}

impl HomeserverWriter for Failing<'_> {
    fn put(
        &self,
        identity: [u8; 32],
        path: String,
        bytes: Vec<u8>,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        if let Some((kind, error)) = &self.refuses
            && path.starts_with(&kind.folder(FOLDER))
        {
            let error = error.clone();
            return Box::pin(async { Err(error) });
        }
        if self.goes_on() {
            HomeserverWriter::put(self.inner, identity, path, bytes)
        } else {
            Self::stopped()
        }
    }

    fn delete(
        &self,
        identity: [u8; 32],
        path: String,
    ) -> BoxFuture<'_, Result<(), TransportError>> {
        if self.goes_on() {
            self.inner.delete(identity, path)
        } else {
            Self::stopped()
        }
    }
}

impl HistoryHomeserver for Failing<'_> {
    fn list(
        &self,
        identity: [u8; 32],
        folder: String,
    ) -> BoxFuture<'_, Result<Vec<String>, TransportError>> {
        self.inner.list(identity, folder)
    }

    fn is_current(&self, identity: [u8; 32]) -> BoxFuture<'_, Result<bool, TransportError>> {
        self.inner.is_current(identity)
    }
}

/// The app ends after any number of writes at the Homeserver, or of answers it took. Every
/// record is found throughout, and the next run goes on until all is moved.
#[tokio::test]
async fn test_history_moves_on_after_a_stop_at_any_step() {
    let mut stops = 0;
    loop {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        let homeserver = Failing::after(&s.w.homeserver, stops);
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let answer = task.run(&homeserver).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        let whole = homeserver.left.load(SeqCst) > 0;
        drop(run);
        found_in_files(&s, "during").await;
        let mut phone = restarted(&s, phone).await;
        phone.receive(None).await.unwrap();
        // The first run ends what was left, the second finds what it could still move.
        move_all(&s, &mut phone).await;
        move_all(&s, &mut phone).await;
        let filed = found_in_files(&s, "after").await;
        assert_eq!(filed.len(), 8, "{stops}");
        assert_eq!(paths(&s, StoredKind::File).len(), 2, "{stops}");
        assert!(phone.reader().scan_raw("histn").await.unwrap().is_empty());
        if whole {
            break;
        }
        stops += 1;
    }
    // Two files, each with a page and a root, then the root and the page the second index took
    // the place of; the ninth change never comes.
    assert_eq!(stops, 9);
}

/// The same for a stop between the writes at the Homeserver and the Dispatch's answer: the task
/// ran, and nobody took its answer, or the batch went through and its answer was lost.
#[tokio::test]
async fn test_history_moves_on_after_an_answer_was_lost() {
    // The list, the first file, the pause after its records' deletes, and the second file.
    let stops = [
        (1, false),
        (2, false),
        (2, true),
        (3, false),
        (4, false),
        (4, true),
    ];
    for (tasks, batch) in stops {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        for taken in 0..tasks {
            let Some(task) = phone.next_history_task(&mut run).await.unwrap() else {
                break;
            };
            let answer = task.run(s.w.homeserver.as_ref()).await;
            if taken + 1 < tasks || batch {
                phone.finish_history_task(&mut run, answer).await.unwrap();
            }
        }
        if batch {
            s.w.dispatch.fail_next(Fault::LoseAnswer {
                path: "/ops".into(),
            });
            // The batch that names the index goes out with the next step.
            let next = phone.next_history_task(&mut run).await;
            assert!(next.is_err(), "{tasks}");
        }
        drop(run);
        found_in_files(&s, "during").await;
        let mut phone = restarted(&s, phone).await;
        phone.receive(None).await.unwrap();
        for _ in 0..3 {
            move_all(&s, &mut phone).await;
        }
        assert_eq!(
            found_in_files(&s, "after").await.len(),
            8,
            "{tasks} {batch}"
        );
        assert_eq!(paths(&s, StoredKind::File).len(), 2, "{tasks} {batch}");
    }
}

/// Two apps move at once. The one whose history record isn't taken deletes nothing, adds its
/// file to the other's index and goes on.
#[tokio::test]
async fn test_history_two_apps_move_at_once() {
    // How many tasks the first one is ahead by.
    for ahead in 0..4 {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        tablet.receive(None).await.unwrap();
        let apps = [&mut phone, &mut tablet];
        let mut runs = Vec::new();
        for app in &apps {
            runs.push(HistoryRun::moving(finished_since(&s, app, 0).await));
        }
        let mut tasks = [ahead, 0];
        loop {
            // The one with fewer steps so far goes next.
            let next = usize::from(tasks[1] < tasks[0]);
            let mut went = false;
            for at in [next, 1 - next] {
                let Some(task) = apps[at].next_history_task(&mut runs[at]).await.unwrap() else {
                    continue;
                };
                let answer = task.run(s.w.homeserver.as_ref()).await;
                apps[at]
                    .finish_history_task(&mut runs[at], answer)
                    .await
                    .unwrap();
                tasks[at] += 1;
                went = true;
                break;
            }
            if !went {
                break;
            }
            assert!(tasks[0] + tasks[1] < 80);
        }
        found_in_files(&s, "during").await;
        for app in [&mut phone, &mut tablet] {
            app.receive(None).await.unwrap();
            move_all(&s, app).await;
            assert!(app.flagged_writes().await.unwrap().is_empty(), "{ahead}");
        }
        assert_eq!(found_in_files(&s, "after").await.len(), 8, "{ahead}");
        assert_eq!(paths(&s, StoredKind::Root).len(), 1, "{ahead}");
        assert_eq!(paths(&s, StoredKind::Page).len(), 1, "{ahead}");
    }
}

/// No record is deleted while the Homeserver doesn't give back what was written, or isn't the
/// user's any more.
#[tokio::test]
async fn test_history_deletes_nothing_the_homeserver_doesnt_give_back() {
    for changes in [
        Some(StoredKind::File),
        Some(StoredKind::Page),
        Some(StoredKind::Root),
        None,
    ] {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut homeserver = Failing::after(&s.w.homeserver, usize::MAX);
        homeserver.changes = changes;
        let written = s.w.dispatch.applied().len();
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        // The list is the first task; then the user leaves this Homeserver.
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(&homeserver).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
        s.w.homeserver.set_left(changes.is_none());
        while let Some(task) = phone.next_history_task(&mut run).await.unwrap() {
            let answer = task.run(&homeserver).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        assert_eq!(s.w.dispatch.applied().len(), written, "{changes:?}");
        // With the Homeserver right again, the next run goes on.
        s.w.homeserver.set_left(false);
        move_all(&s, &mut phone).await;
        move_all(&s, &mut phone).await;
        assert_eq!(found_in_files(&s, "new").await.len(), 8, "{changes:?}");
    }
}

/// A record another app writes while its file is on the way stays, with what that app wrote. It
/// moves again later, and both files then have it.
#[tokio::test]
async fn test_history_record_written_meanwhile_stays_and_moves_again() {
    for heard in [false, true] {
        let (s, mut phone) = with_finished_records().await;
        let mut tablet = joined(&s, "tablet").await;
        tablet.list_collection(&items()).await.unwrap();
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        // The list; then the first file and its index are written.
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        phone.finish_history_task(&mut run, answer).await.unwrap();
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let written = task.run(s.w.homeserver.as_ref()).await;
        let later = value(&["r1", &"x".repeat(60_000), "later"]);
        tablet
            .put_record(&s.target("r1"), &later, vec![])
            .await
            .unwrap();
        if heard {
            phone.receive(None).await.unwrap();
        }
        phone.finish_history_task(&mut run, written).await.unwrap();
        finish(&s, &mut phone, &mut run).await;
        assert!(live_at_dispatch(&s, &phone, "r1"));
        for natural in ["r0", "r2", "r3"] {
            assert!(!live_at_dispatch(&s, &phone, natural), "{natural}");
        }
        phone.receive(None).await.unwrap();
        let record = held(&s, &phone, "r1").await.unwrap();
        assert_eq!(record.content.value(), Some(later.as_slice()));
        s.w.clock.advance_ms(MOVE_AFTER);
        // With what fills a file again: values that no file has yet.
        for natural in ["r0", "r2", "r3", "r4", "r5"] {
            let target = s.target(natural);
            phone.read_record(&target).await.unwrap();
            let again = value(&[natural, &"x".repeat(60_000), "again"]);
            phone.put_record(&target, &again, vec![]).await.unwrap();
        }
        s.w.clock.advance_ms(MOVE_AFTER);
        phone.receive(None).await.unwrap();
        move_all(&s, &mut phone).await;
        assert!(!live_at_dispatch(&s, &phone, "r1"));
        let [Found::Values(values)] = &look_up(&s, &phone, &["r1"]).await[..] else {
            panic!("not found");
        };
        assert_eq!(values.len(), 2);
        assert!(values.contains(&later) && values.contains(&big("r1")));
    }
}

/// A record that came back after a provider loss is deleted as the very upload the app read, so a
/// conflict shows the write that is there instead. That record stays, and the others go.
#[tokio::test]
async fn test_history_record_brought_back_and_written_meanwhile_stays() {
    let s = with_history();
    let mut tablet = joined(&s, "tablet").await;
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put(&s, &mut phone, natural).await;
    }
    lose_service(&s, 1);
    follow_the_loss(&mut phone).await;
    follow_the_loss(&mut tablet).await;
    let loss = tablet.recovery_info().await.unwrap().unwrap().loss;
    s.w.clock.set_ms(loss.uncertain_until_ms + MOVE_AFTER);
    for app in [&mut phone, &mut tablet] {
        app.receive(None).await.unwrap();
        app.list_collection(&items()).await.unwrap();
    }
    background(&s, &mut tablet).await;
    let mut run = HistoryRun::moving(finished_since(&s, &tablet, 0).await);
    while paths(&s, StoredKind::Root).is_empty() {
        let task = tablet.next_history_task(&mut run).await.unwrap().unwrap();
        let answer = task.run(s.w.homeserver.as_ref()).await;
        if !paths(&s, StoredKind::Root).is_empty() {
            let later = value(&["r1", "later"]);
            put_value(&s, &mut phone, "r1", &later).await;
        }
        tablet.finish_history_task(&mut run, answer).await.unwrap();
    }
    finish(&s, &mut tablet, &mut run).await;
    assert!(live_at_dispatch(&s, &tablet, "r1"));
    for natural in ["r0", "r2", "r3"] {
        assert!(!live_at_dispatch(&s, &tablet, natural), "{natural}");
    }
}

/// A device restored from a backup made between the writes at the Homeserver and the history
/// record's removes nothing that the index names by now: the first index, or one that follows the
/// index in the backup.
#[tokio::test]
async fn test_history_restored_app_removes_no_listed_file() {
    for written in 1..=2 {
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
        while paths(&s, StoredKind::File).len() < written {
            let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
            let answer = task.run(s.w.homeserver.as_ref()).await;
            phone.finish_history_task(&mut run, answer).await.unwrap();
        }
        let noted = phone.reader().scan_raw("histn").await.unwrap();
        assert!(!noted.is_empty(), "{written}");
        let backup = phone.backup().await.unwrap();
        finish(&s, &mut phone, &mut run).await;
        let files = paths(&s, StoredKind::File);
        assert_eq!(files.len(), 2, "{written}");
        drop(phone);
        let store: Arc<dyn StateStore> = Arc::new(MemoryStore::new());
        let (env, config) = (s.env_on(store), World::config());
        let restored = App::restore(env, s.protocol.clone(), config, &backup);
        let mut restored = Box::pin(restored).await.unwrap();
        // Until it has listed the records, it does nothing.
        assert_eq!(move_all(&s, &mut restored).await, 0, "{written}");
        restored.receive(None).await.unwrap();
        assert!(move_all(&s, &mut restored).await > 0, "{written}");
        let mut other = joined(&s, "new").await;
        let found = found_by(&s, &mut other, &RECORDS, big).await;
        assert_eq!(found.len(), 8, "{written}");
        // No part of the index was lost, so a record it doesn't list never moved.
        assert_eq!(moved(&s, &other, "z").await, Moved::NotListed, "{written}");
        for path in files {
            assert!(
                paths(&s, StoredKind::File).contains(&path),
                "{written}: {path}"
            );
        }
    }
}

/// A row of a history that the device can't read fails every step of that history. A restore in
/// place, which leaves the other rows, deletes it, also where it is of the backup restored last.
/// The app then reads the index again from the Homeserver.
#[tokio::test]
async fn test_history_row_that_doesnt_read_goes_with_a_restore_in_place() {
    let not_a_note = json!({ "file": b64(&[1; 32]), "replaced": ["x"], "own": [] });
    for (prefix, is_json) in ["hist/", "histp/", "histn/"]
        .into_iter()
        .flat_map(|prefix| [(prefix, false), (prefix, true)])
    {
        let case = format!("{prefix}, JSON: {is_json}");
        let (s, mut phone) = Box::pin(with_finished_records()).await;
        let backup = phone.backup().await.unwrap();
        move_all(&s, &mut phone).await;
        let listed = moved(&s, &phone, "r0").await;
        assert!(matches!(listed, Moved::Listed(_)), "{case}");
        for restored_before in [false, true] {
            let mut rows = phone.reader().scan_raw(prefix).await.unwrap();
            let (rest, row) = rows.pop().unwrap_or_else(|| {
                let key = phone.record_key(&history()).unwrap();
                (b64(&key), encode(&not_a_note).unwrap())
            });
            let mut row: Value = serde_json::from_slice(&row).unwrap();
            match prefix {
                "hist/" => row["d"]["root"]["json"] = json!("{}"),
                "histp/" => row["d"] = json!("{}"),
                _ => row["d"] = not_a_note.clone(),
            }
            let damaged = if is_json {
                serde_json::to_vec(&row).unwrap()
            } else {
                b"not a value".to_vec()
            };
            let key = format!("{prefix}{rest}");
            let mut tx = phone.tx().unwrap();
            tx.put_raw(&key, damaged.clone()).unwrap();
            phone.commit(tx).await.unwrap();
            phone = restarted(&s, phone).await;
            let mut run = HistoryRun::moving(finished_since(&s, &phone, 0).await);
            let (_, error) = failed_at(s.w.homeserver.as_ref(), &mut phone, &mut run).await;
            let corrupt = matches!(error, AppError::Store(StoreError::Corrupt));
            assert!(corrupt, "{case}: {error:?}");
            drop(phone);
            let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
            phone = Box::pin(restored).await.unwrap();
            assert!(!phone.already_restored(), "{case}, {restored_before}");
            let rows = phone.reader().scan_raw(prefix).await.unwrap();
            assert!(rows.iter().all(|(_, row)| *row != damaged), "{case}");
            phone.refresh_identity().await.unwrap();
            phone.receive(None).await.unwrap();
            move_all(&s, &mut phone).await;
            assert_eq!(moved(&s, &phone, "r0").await, listed, "{case}");
        }
        drop(phone);
        let restored = App::restore(s.env(), s.protocol.clone(), World::config(), &backup);
        assert!(Box::pin(restored).await.unwrap().already_restored());
    }
}

/// An account that was erased and begun again finds the files it left when it first moves.
#[tokio::test]
async fn test_history_first_move_joins_the_index_left_at_the_homeserver() {
    let (s, mut phone) = with_finished_records().await;
    let left = put_file(&s, &phone, &[("old", &["1"])]);
    put_index(&s, &phone, std::slice::from_ref(&left));
    move_all(&s, &mut phone).await;
    assert_eq!(
        moved(&s, &phone, "old").await,
        Moved::Listed(vec![left.name])
    );
    assert_eq!(found_in_files(&s, "new").await.len(), 8);
}

/// A record whose value an index already lists needs no new file: it is deleted once that file
/// was read, on condition that the history record still lists it.
#[tokio::test]
async fn test_history_deletes_a_record_a_listed_file_has() {
    let (s, mut phone) = with_finished_records().await;
    let mut content = HistoryFile::default();
    for natural in ["r0", "r1"] {
        let target = s.target(natural);
        let key = phone.record_key(&target).unwrap();
        // One of them with another value.
        let value = if natural == "r0" {
            big("r0")
        } else {
            value(&["r1"])
        };
        assert!(content.add(&target.collection.name, key, &value).unwrap());
    }
    let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
    let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    let finished = finished_since(&s, &phone, 0).await;
    let mut run = HistoryRun::moving(finished[..2].to_vec());
    let before = s.w.dispatch.applied().len();
    finish(&s, &mut phone, &mut run).await;
    assert!(!live_at_dispatch(&s, &phone, "r0"));
    assert!(live_at_dispatch(&s, &phone, "r1"));
    let applied = s.w.dispatch.applied();
    let [delete] = &applied[before..] else {
        panic!("{} writes", applied.len() - before);
    };
    let key = phone.record_key(&history()).unwrap();
    let version = phone.shared_record(&key).await.unwrap().unwrap().version;
    assert!(
        delete
            .body()
            .conditions
            .contains(&Condition::RecordVersion { key, version })
    );
    assert_eq!(
        look_up(&s, &phone, &["r0"]).await,
        [Found::Values(vec![big("r0")])]
    );
}

/// A record written after the protocol found it finished stays, however long ago that write is.
#[tokio::test]
async fn test_history_moves_only_the_version_that_was_found_finished() {
    let (s, mut phone) = with_finished_records().await;
    let mut finished = finished_since(&s, &phone, 0).await;
    put(&s, &mut phone, "r1").await;
    // Enough later ones for a file that would have it too.
    let later = ["s0", "s1", "s2", "s3"];
    for natural in later {
        put(&s, &mut phone, natural).await;
    }
    finished.extend(finished_of(&s, &phone, &later, 0).await);
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    finish(&s, &mut phone, &mut HistoryRun::moving(finished)).await;
    for natural in RECORDS.iter().chain(&later) {
        let stays = ["r1", "s3"].contains(natural);
        assert_eq!(live_at_dispatch(&s, &phone, natural), stays, "{natural}");
    }
}

/// A record whose value leaves out something the app has seen of it stays: no file with that value
/// would have it.
#[tokio::test]
async fn test_history_leaves_a_record_whose_value_lacks_what_was_seen() {
    let (s, mut phone) = with_finished_records().await;
    let key = phone.record_key(&s.target("r0")).unwrap();
    let mark = value(&["r0", "more"]);
    let mut tx = phone.tx().unwrap();
    tx.put(&seen_key(&key), &SeenMark { mark }).unwrap();
    phone.commit(tx).await.unwrap();
    let seen = phone.record_seen(&key).await.unwrap();
    assert_eq!(ids(seen.as_deref()), ["r0", "more"]);
    move_all(&s, &mut phone).await;
    for (at, natural) in RECORDS.iter().enumerate() {
        // The others fill two files.
        let stays = at == 0 || at == 9;
        assert_eq!(live_at_dispatch(&s, &phone, natural), stays, "{natural}");
    }
}

/// What the app saw of a record it deleted itself stays while no listed file accounts for it. The
/// file is read once.
#[tokio::test]
async fn test_history_keeps_what_it_saw_of_a_deleted_record_no_file_accounts_for() {
    for (filed, goes) in [(&["1"][..], false), (&["1", "2"], true)] {
        let s = with_history();
        let mut phone = joined(&s, "phone").await;
        put_value(&s, &mut phone, "a", &value(&["1", "2"])).await;
        let file = put_file(&s, &phone, &[("a", filed)]);
        let root = put_index(&s, &phone, std::slice::from_ref(&file));
        name_root(&mut phone, root).await;
        delete_as_moved(&s, &mut phone, "a").await;
        phone.receive(None).await.unwrap();
        // The root, its page and the file.
        assert_eq!(background(&s, &mut phone).await, 3, "{filed:?}");
        let key = phone.record_key(&s.target("a")).unwrap();
        let seen = phone.record_seen(&key).await.unwrap();
        assert_eq!(ids(seen.as_deref()).is_empty(), goes, "{filed:?}");
        assert_eq!(held(&s, &phone, "a").await.is_none(), goes, "{filed:?}");
        let listed = Moved::Listed(vec![file.name]);
        assert_eq!(moved(&s, &phone, "a").await, listed, "{filed:?}");
        assert_eq!(background(&s, &mut phone).await, 0, "{filed:?}");
    }
}

/// A listed file that has another value of a finished record is read once, not at every run.
#[tokio::test]
async fn test_history_reads_a_file_with_another_value_once() {
    let (s, mut phone) = with_finished_records().await;
    let file = put_file(&s, &phone, &[("r0", &["r0"])]);
    let root = put_index(&s, &phone, std::slice::from_ref(&file));
    name_root(&mut phone, root).await;
    let finished = finished_of(&s, &phone, &RECORDS[..1], 0).await;
    // The root, its page and the file.
    for tasks in [3, 0] {
        let mut run = HistoryRun::moving(finished.clone());
        assert_eq!(finish(&s, &mut phone, &mut run).await, tasks);
    }
    assert!(live_at_dispatch(&s, &phone, "r0"));
}

/// A file counts for a delete only while the current index lists the record there, also when
/// another index takes that one's place while the app reads the file: one without the file, or one
/// that names it and leaves the record out.
#[tokio::test]
async fn test_history_deletes_nothing_the_current_index_doesnt_list() {
    for named in [false, true] {
        let (s, mut phone) = with_finished_records().await;
        let mut tablet = joined(&s, "tablet").await;
        let target = s.target("r0");
        let key = phone.record_key(&target).unwrap();
        let mut content = HistoryFile::default();
        let added = content.add(&target.collection.name, key, &big("r0"));
        assert!(added.unwrap());
        let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
        let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
        name_root(&mut phone, root).await;
        background(&s, &mut phone).await;
        let mut run = HistoryRun::moving(finished_of(&s, &phone, &["r0"], 0).await);
        let task = phone.next_history_task(&mut run).await.unwrap().unwrap();
        let read = task.run(s.w.homeserver.as_ref()).await;
        let other = if named {
            let other = phone.record_key(&s.target("z")).unwrap();
            ListedFile::new(name, [&other]).unwrap()
        } else {
            put_file(&s, &phone, &[("z", &["1"])])
        };
        let root = put_index(&s, &phone, &[other]);
        tablet.read_record(&history()).await.unwrap();
        name_root(&mut tablet, root).await;
        phone.receive(None).await.unwrap();
        phone.finish_history_task(&mut run, read).await.unwrap();
        finish(&s, &mut phone, &mut run).await;
        assert_eq!(moved(&s, &phone, "r0").await, Moved::Listed(vec![name]));
        assert!(live_at_dispatch(&s, &phone, "r0"), "{named}");
    }
}

/// Without the key of the current data epoch the app can write no file, so it moves nothing until
/// its key bundle brings it.
#[tokio::test]
async fn test_history_moves_nothing_without_the_current_key() {
    let (s, mut phone) = with_finished_records().await;
    s.w.next_doc(|body| body.data_epoch = 2);
    phone.refresh_identity().await.unwrap();
    let written = s.w.dispatch.applied().len();
    assert!(movable(&s, &phone).await.is_empty());
    assert_eq!(move_all(&s, &mut phone).await, 0);
    assert_eq!(s.w.dispatch.applied().len(), written);
    phone.state.scope_keys.keys.extend(next_key(&s).keys);
    assert_eq!(movable(&s, &phone).await, RECORDS);
    assert!(move_all(&s, &mut phone).await > 0);
    assert!(!live_at_dispatch(&s, &phone, "r0"));
}

/// A file of an earlier index that the current one leaves out is found by this device alone, so
/// a record in it stays.
#[tokio::test]
async fn test_history_keeps_a_record_only_an_earlier_index_has() {
    let (s, mut phone) = with_finished_records().await;
    let target = s.target("r0");
    let key = phone.record_key(&target).unwrap();
    let mut content = HistoryFile::default();
    let added = content.add(&target.collection.name, key, &big("r0"));
    assert!(added.unwrap());
    let name = put_stored(&s, &phone, StoredKind::File, &content.to_json().unwrap());
    let root = put_index(&s, &phone, &[content.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let other = put_file(&s, &phone, &[("z", &["1"])]);
    let root = put_index(&s, &phone, &[other]);
    name_root(&mut phone, root).await;
    let finished = finished_since(&s, &phone, 0).await;
    let mut run = HistoryRun::moving(finished[..2].to_vec());
    finish(&s, &mut phone, &mut run).await;
    assert_eq!(moved(&s, &phone, "r0").await, Moved::Listed(vec![name]));
    assert!(live_at_dispatch(&s, &phone, "r0"));
}

/// After a provider loss the next service may have no history record, though the app holds the one
/// of the lost service. An app that may write it and not create it moves nothing then, and has
/// nothing to judge.
#[tokio::test]
async fn test_history_moves_nothing_where_it_would_have_to_create_the_record() {
    let s = with_history();
    let policy = Policy::new("sample-a", &["sample-a"]).with_create_scope("sample-update");
    let record = Collection::new("sample.history", policy.permanent(None));
    *s.protocol.collections.lock().unwrap() = Some(vec![items(), record.clone()]);
    let mut writer = join_scoped(&s, "writer", &["sample-a", "sample-update"]).await;
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put(&s, &mut phone, natural).await;
    }
    let file = put_file(&s, &phone, &[("a", &["1"])]);
    let root = put_index(&s, &phone, &[file]);
    let value = HistoryPointer::new(root).to_json().unwrap();
    let target = RecordTarget::new(record, b"");
    writer.put_record(&target, &value, vec![]).await.unwrap();
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS);
    let row = record_key_of(&phone.record_key(&target).unwrap());
    let mut held: Value = phone.reader().get(&row).await.unwrap().unwrap();
    held["gone"] = json!(true);
    let mut tx = phone.tx().unwrap();
    tx.put(&row, &held).unwrap();
    phone.commit(tx).await.unwrap();
    assert!(movable(&s, &phone).await.is_empty());
    let applied = s.w.dispatch.applied().len();
    move_all(&s, &mut phone).await;
    assert_eq!(s.w.dispatch.applied().len(), applied);
}
