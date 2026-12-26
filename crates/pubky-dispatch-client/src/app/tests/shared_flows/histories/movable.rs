//! Which records a protocol has to judge before a move (Dispatch spec 10.4 "Moving records").

use std::collections::{BTreeMap, BTreeSet};

use pubky_dispatch_core::ops::RecordVersion;

use super::super::collection_index::{Counting, assert_rows_match, fill, wallet_on};
use super::moving::{
    MOVE_AFTER, RECORDS, finished_now, finished_of, held, move_all, paths, put_value,
    with_finished_records,
};
use super::*;
use crate::app::records::{HeldRow, SeenMark, collection_prefix, seen_key};
use crate::app::{FileFill, Movable, SharedRecord, ToJudge};
use crate::error::StoreError;

/// The natural keys of [`RECORDS`] that `app` says could move, in its order.
pub(super) async fn movable(s: &Setup, app: &App) -> Vec<&'static str> {
    movable_but(s, app, &BTreeMap::new()).await
}

/// As [`movable`], where these stay for the protocol.
async fn movable_but(
    s: &Setup,
    app: &App,
    stays: &BTreeMap<[u8; 32], RecordVersion>,
) -> Vec<&'static str> {
    let name = |record: &SharedRecord| {
        let is_it = |n: &&&str| app.record_key(&s.target(n)).unwrap() == record.key;
        *RECORDS.iter().find(is_it).unwrap()
    };
    let movable = all_movable(app, &["sample.items"], stays).await;
    for one in &movable {
        let written = app.last_write_ms(&one.record).await.unwrap();
        assert_eq!(written, Some(one.written_ms));
        assert!(app.may_move_since(one.written_ms));
    }
    movable.iter().map(|one| name(&one.record)).collect()
}

/// The records of `collections` that could move, one history after the other.
pub(super) async fn all_movable(
    app: &App,
    collections: &[&str],
    stays: &BTreeMap<[u8; 32], RecordVersion>,
) -> Vec<Movable> {
    let mut all = Vec::new();
    for next in app.movable(collections, stays).await.unwrap().concat() {
        all.extend(app.movable_record(&next).await.unwrap());
    }
    all
}

/// Nothing is there to judge until the last writes of enough records for a file are old enough.
/// Then a protocol that is done with all of them has them moved.
#[tokio::test]
async fn test_history_movable_records_fill_a_file() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    for natural in RECORDS {
        put_value(&s, &mut phone, natural, &moving::big(natural)).await;
    }
    let mut written = Vec::new();
    for natural in RECORDS {
        let record = held(&s, &phone, natural).await.unwrap();
        written.push(record.written_at_ms.unwrap());
    }
    // Four of them fill a file, which only shows with the fifth.
    let start = written[4] + MOVE_AFTER;
    for (now, there) in [(start - 1, 0), (start, 5)] {
        s.w.clock.set_ms(now);
        phone.receive(None).await.unwrap();
        assert!(!phone.may_move_since(written[5]));
        assert_eq!(movable(&s, &phone).await, RECORDS[..there], "{now}");
    }
    let mut file = FileFill::default();
    let mut finished = Vec::new();
    for one in all_movable(&phone, &["sample.items"], &BTreeMap::new()).await {
        assert_eq!(file.add(&one.record), finished.len() == 4);
        finished.push(finished_now(&one));
    }
    finish(&s, &mut phone, &mut HistoryRun::moving(finished)).await;
    assert_eq!(paths(&s, StoredKind::File).len(), 1);
    assert!(movable(&s, &phone).await.is_empty());
}

/// A record the protocol keeps isn't judged again before another write of it, and doesn't count
/// for the file.
#[tokio::test]
async fn test_history_movable_leaves_out_what_stays_for_the_protocol() {
    let (s, mut phone) = with_finished_records().await;
    assert_eq!(movable(&s, &phone).await, RECORDS);
    let mut stays = BTreeMap::new();
    for record in finished_of(&s, &phone, &RECORDS[..5], 0).await {
        stays.insert(record.key, record.version);
    }
    assert_eq!(movable_but(&s, &phone, &stays).await, RECORDS[5..]);
    let more = finished_of(&s, &phone, &RECORDS[5..6], 0).await;
    let mut fewer = stays.clone();
    fewer.insert(more[0].key, more[0].version);
    assert!(movable_but(&s, &phone, &fewer).await.is_empty());
    let again = moving::big("r0");
    put_value(&s, &mut phone, "r0", &again).await;
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    let mut expected = RECORDS[5..].to_vec();
    expected.push("r0");
    assert_eq!(movable_but(&s, &phone, &stays).await, expected);
}

/// Records that no history file has room for don't hide those behind them.
#[tokio::test]
async fn test_history_movable_leaves_out_what_fits_no_file() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let deep = format!("{}{}", "[".repeat(124), "]".repeat(124));
    let deep = format!(r#"{{"items":["r0"],"nested":{deep}}}"#);
    // One that the Dispatch takes, and no file with what it says of the record.
    let large = value(&["r1", &"x".repeat(262_081)]);
    put_value(&s, &mut phone, "r0", deep.as_bytes()).await;
    put_value(&s, &mut phone, "r1", &large).await;
    for natural in &RECORDS[2..] {
        put_value(&s, &mut phone, natural, &moving::big(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    assert_eq!(movable(&s, &phone).await, RECORDS[2..]);
    move_all(&s, &mut phone).await;
    assert_eq!(paths(&s, StoredKind::File).len(), 1);
}

/// Where a move was cut off, the rest of its file is there to judge without another full file. An
/// app that the Homeserver refuses the folder has no other records to judge.
#[tokio::test]
async fn test_history_movable_has_the_rest_of_a_listed_file() {
    let (s, mut phone) = with_finished_records().await;
    // The index names a file with these, and they are still at the Dispatch.
    let content = RECORDS.map(moving::big);
    let mut file = HistoryFile::default();
    for (natural, value) in RECORDS.iter().zip(&content).take(2) {
        let target = s.target(natural);
        let key = phone.record_key(&target).unwrap();
        assert!(file.add(&target.collection.name, key, value).unwrap());
    }
    let name = put_stored(&s, &phone, StoredKind::File, &file.to_json().unwrap());
    let root = put_index(&s, &phone, &[file.listed(name).unwrap()]);
    name_root(&mut phone, root).await;
    background(&s, &mut phone).await;
    let mut stays = BTreeMap::new();
    for record in finished_of(&s, &phone, &RECORDS[4..], 0).await {
        stays.insert(record.key, record.version);
    }
    assert_eq!(movable_but(&s, &phone, &stays).await, RECORDS[..2]);
    assert_eq!(movable(&s, &phone).await, RECORDS);
    let lists = phone.movable(&["sample.items"], &BTreeMap::new()).await;
    let filed = lists.unwrap().concat().into_iter().map(|of| of.is_filed());
    assert!(filed.eq((0..RECORDS.len()).map(|at| at < 2)));
    let refuses = Refuses {
        homeserver: &s.w.homeserver,
        writes: true,
    };
    let finished = finished_of(&s, &phone, &RECORDS[2..], 0).await;
    let mut run = HistoryRun::moving(finished);
    // It reads the listed file, then it writes one.
    assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 2);
    assert_eq!(movable(&s, &phone).await, RECORDS[..2]);
    let mut run = HistoryRun::moving(finished_of(&s, &phone, &RECORDS, 0).await);
    // It reads the file again, and pauses after the deletes.
    assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 2);
    assert!(movable(&s, &phone).await.is_empty());
}

/// A record written since the list was made isn't given: the list says nothing of the new write.
#[tokio::test]
async fn test_history_movable_record_is_none_after_another_write() {
    let (s, mut phone) = with_finished_records().await;
    let lists = phone.movable(&["sample.items"], &BTreeMap::new()).await;
    put_value(&s, &mut phone, "r7", &moving::big("r7")).await;
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    for (at, next) in lists.unwrap().concat().iter().enumerate() {
        let movable = phone.movable_record(next).await.unwrap();
        assert_eq!(movable.is_none(), at == 7, "{at}");
    }
}

/// Records that moved while the app was away, which it knows only as deleted, are none to judge.
#[tokio::test]
async fn test_history_movable_leaves_out_what_is_only_deleted() {
    let s = with_history();
    let mut phone = joined(&s, "phone").await;
    let mut tablet = joined(&s, "tablet").await;
    for natural in RECORDS {
        put_value(&s, &mut phone, natural, &moving::big(natural)).await;
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    move_all(&s, &mut phone).await;
    s.w.clock.advance_ms(MOVE_AFTER);
    tablet.receive(None).await.unwrap();
    assert_ne!(index_of(&s, &mut tablet, &["r0"]).await, 0);
    let moved = held(&s, &tablet, "r0").await.unwrap();
    assert_eq!(moved.content, RecordContent::Deleted);
    let lists = tablet.movable(&["sample.items"], &BTreeMap::new()).await;
    assert_eq!(lists.unwrap(), Vec::<Vec<ToJudge>>::new());
}

/// Where records of one name and read scope belong to two histories by their other scopes, each is
/// given for its own alone.
#[tokio::test]
async fn test_history_movable_gives_a_record_for_its_own_history() {
    let s = with_history();
    let policies = [&["sample-a"][..], &["sample-a", "sample-b"]];
    let [narrow, wide] = policies.map(|writes| Policy::new("sample-a", writes));
    let members = [&narrow, &wide].map(|own| Collection::new("sample.items", own.clone()));
    let mut collections = members.to_vec();
    let histories = narrow.permanent(None);
    collections.push(Collection::with_sub_scopes("sample.history", histories));
    collections.push(Collection::new("sample.history", wide.permanent(None)));
    *s.protocol.collections.lock().unwrap() = Some(collections);
    let mut phone = joined(&s, "phone").await;
    for (at, natural) in RECORDS.iter().enumerate() {
        let target = RecordTarget::new(members[at % 2].clone(), natural.as_bytes());
        let content = moving::big(natural);
        let put = phone.put_record(&target, &content, vec![]).await;
        put.unwrap();
    }
    s.w.clock.advance_ms(MOVE_AFTER);
    phone.receive(None).await.unwrap();
    let lists = phone.movable(&["sample.items"], &BTreeMap::new()).await;
    let mut given = BTreeSet::new();
    for list in lists.unwrap() {
        let mut policies = Vec::new();
        for next in &list {
            if let Some(one) = phone.movable_record(next).await.unwrap() {
                policies.push(one.record.policy);
                assert!(given.insert(one.record.key));
            }
        }
        assert_eq!(policies.len(), RECORDS.len() / 2);
        assert!(policies.iter().all(|policy| *policy == policies[0]));
    }
    assert_eq!(given.len(), RECORDS.len());
}

/// What the index says of a record doesn't make it move: the record itself has to be old enough,
/// at the version named. A row that doesn't read is damage.
#[tokio::test]
async fn test_history_movable_goes_by_the_record_not_by_its_row() {
    let (s, mut phone) = with_finished_records().await;
    put_value(&s, &mut phone, "r0", &moving::big("r0")).await;
    let key = phone.record_key(&s.target("r0")).unwrap();
    let index = collection_prefix(&phone.collection_id("sample.items"));
    let row_key = format!("{index}{}", b64(&key));
    let row: HeldRow = phone.reader().get(&row_key).await.unwrap().unwrap();
    let mut older = row.clone();
    older.written_at_ms = Some(1);
    let mut earlier = older.clone();
    earlier.version = RecordVersion::new(row.version.generation, 1);
    for row in [row, older, earlier] {
        let mut tx = phone.tx().unwrap();
        tx.put(&row_key, &row).unwrap();
        phone.commit(tx).await.unwrap();
        assert_eq!(movable(&s, &phone).await, RECORDS[1..], "{row:?}");
    }
    let mut tx = phone.tx().unwrap();
    tx.put(&row_key, &true).unwrap();
    phone.commit(tx).await.unwrap();
    let refused = phone.movable(&["sample.items"], &BTreeMap::new()).await;
    assert!(matches!(refused, Err(AppError::Store(StoreError::Corrupt))));
}

/// A look for records to judge opens none, however many there are, and each one is opened for
/// itself.
#[tokio::test]
async fn test_history_movable_opens_no_record() {
    let mut reads = Vec::new();
    for (count, pad) in [(3, 60_000), (12, 60_000), (24, 60_000), (24, 1_000)] {
        let s = Setup::new();
        s.protocol.has_history.store(true, SeqCst);
        let store = Arc::new(Counting::default());
        let collections = vec![items(), history().collection];
        let mut app = wallet_on(&s, store.clone(), collections).await;
        fill(&mut app, &items(), count, pad).await;
        let fills = count * pad > 262_140;
        for is_due in [false, true] {
            store.take();
            let lists = app.movable(&["sample.items"], &BTreeMap::new()).await;
            let listed = lists.unwrap().concat();
            reads.push(store.take().gets);
            let there = if is_due && fills { count } else { 0 };
            assert_eq!(listed.len(), there, "{count}, {pad}");
            let mut each = BTreeSet::new();
            for next in &listed {
                assert!(app.movable_record(next).await.unwrap().is_some());
                each.insert(store.take().gets);
            }
            assert!(each.len() <= 1, "{each:?}");
            s.w.clock.advance_ms(MOVE_AFTER);
            app.receive(None).await.unwrap();
        }
    }
    // What says whether the app may write at all.
    assert!(reads.iter().all(|gets| *gets <= reads[1]), "{reads:?}");
}

/// Where the protocol's mark differs from the one its value alone gives, the whole comparison
/// decides: the same items in another order are all there, and one that the value lacks isn't.
#[tokio::test]
async fn test_history_movable_compares_a_mark_that_differs_from_its_value() {
    let (s, mut phone) = with_finished_records().await;
    let pad = "x".repeat(60_000);
    for (seen, moves) in [
        (vec![pad.as_str(), "r0"], true),
        (vec!["r0", &pad, "more"], false),
        (vec!["r0", &pad], true),
        (vec!["r0"], true),
    ] {
        let key = phone.record_key(&s.target("r0")).unwrap();
        let mark = value(&seen);
        let mut tx = phone.tx().unwrap();
        tx.put(&seen_key(&key), &SeenMark { mark }).unwrap();
        phone.commit(tx).await.unwrap();
        let from = usize::from(!moves);
        assert_eq!(movable(&s, &phone).await, RECORDS[from..], "{}", seen.len());
    }
}

/// A generator of numbers from a seed.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 16).unwrap() % n
    }
}

/// What a record of the random histories is, by all that was done to it.
struct Written {
    target: RecordTarget,
    at_ms: u64,
    /// Whether the app has seen something of it that its value lacks.
    lacks: bool,
    stays: bool,
}

/// Records of two histories, written at any time by two apps, some again, some that the protocol
/// keeps, that no file has room for, or whose value lacks something: at every moment those that
/// could move are what the rules say of each one, the oldest write first, and nothing of a history
/// whose records can't fill a file. The index of the records always says what they are.
#[tokio::test]
async fn test_history_movable_in_random_histories() {
    let mut offered = 0;
    for seed in 1..=12_u64 {
        let mut numbers = Numbers(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let fixed = Policy::new("sample-a", &["sample-a"]);
        let items = Collection::with_sub_scopes("sample.items", fixed.clone());
        let histories = Collection::with_sub_scopes("sample.history", fixed.permanent(None));
        let s = with_history();
        *s.protocol.collections.lock().unwrap() = Some(vec![items.clone(), histories]);
        let members = [items.clone(), items.sub_scope("shop").unwrap()];
        let mut apps = [joined(&s, "phone").await, joined(&s, "tablet").await];
        let mut written: BTreeMap<[u8; 32], Written> = BTreeMap::new();
        for step in 0..60 {
            let known = written.keys().copied().nth(numbers.below(24));
            let writer = numbers.below(2);
            match numbers.below(12) {
                0..=5 => {
                    let natural = format!("r{step}");
                    let member = members[numbers.below(2)].clone();
                    let target = RecordTarget::new(member, natural.as_bytes());
                    let len = [500, 60_000, 60_000, 90_000, 90_000, 262_081][numbers.below(6)];
                    let content = value(&[&natural, &"x".repeat(len)]);
                    let put = apps[writer].put_record(&target, &content, vec![]);
                    let key = put.await.unwrap().key;
                    let at_ms = s.w.clock.now_ms();
                    let one = Written {
                        target,
                        at_ms,
                        lacks: false,
                        stays: false,
                    };
                    written.insert(key, one);
                }
                6 => {
                    if let Some(one) = known.and_then(|key| written.get_mut(&key))
                        && !one.lacks
                    {
                        let key = apps[writer].record_key(&one.target).unwrap();
                        apps[writer].receive(None).await.unwrap();
                        let held = apps[writer].shared_record(&key).await.unwrap().unwrap();
                        let again = held.content.value().unwrap();
                        let put = apps[writer].put_record(&one.target, again, vec![]);
                        put.await.unwrap();
                        one.at_ms = s.w.clock.now_ms();
                    }
                }
                7 => {
                    if let Some(one) = known.and_then(|key| written.get_mut(&key)) {
                        one.stays = !one.stays;
                    }
                }
                8 => {
                    if let Some(key) = known {
                        let mark = value(&["more"]);
                        let mut tx = apps[0].tx().unwrap();
                        tx.put(&seen_key(&key), &SeenMark { mark }).unwrap();
                        apps[0].commit(tx).await.unwrap();
                        written.get_mut(&key).unwrap().lacks = true;
                    }
                }
                9 => {
                    let movable = all_movable(&apps[0], &[&items.name], &BTreeMap::new()).await;
                    let finished = movable.iter().map(finished_now).collect();
                    finish(&s, &mut apps[0], &mut HistoryRun::moving(finished)).await;
                    written.retain(|key, _| !s.w.dispatch.record(key).unwrap().state.deleted);
                }
                _ => {
                    let days = u64::try_from(numbers.below(20)).unwrap();
                    s.w.clock.advance_ms(days * DAY_MS);
                }
            }
            s.w.clock.advance_ms(1);
            apps[0].receive(None).await.unwrap();
            let phone = &apps[0];
            assert_rows_match(phone).await;
            let mut stays = BTreeMap::new();
            let mut free = [Vec::new(), Vec::new()];
            for (key, one) in &written {
                let record = phone.shared_record(key).await.unwrap().unwrap();
                if one.stays {
                    stays.insert(*key, record.version);
                } else if !FileFill::default().add(&record) && phone.may_move_since(one.at_ms) {
                    let member = usize::from(one.target.collection != items);
                    free[member].push((one.at_ms, *key, record, one.lacks));
                }
            }
            let mut expected = Vec::new();
            for mut of_member in free {
                of_member.sort_by_key(|(at_ms, key, ..)| (*at_ms, *key));
                let mut file = FileFill::default();
                if of_member.iter().any(|(_, _, record, _)| file.add(record)) {
                    // One whose value lacks something is judged by the client itself.
                    of_member.retain(|(.., lacks)| !lacks);
                    expected.extend(of_member.iter().map(|(at_ms, key, ..)| (*at_ms, *key)));
                }
            }
            let mut given = all_movable(phone, &[&items.name], &stays).await;
            // The history of the sub-scope last.
            given.sort_by_key(|one| one.record.policy.read_scope.len());
            let given = given.iter().map(|one| (one.written_ms, one.record.key));
            assert_eq!(
                given.collect::<Vec<_>>(),
                expected,
                "seed {seed}, step {step}"
            );
            offered += expected.len();
        }
    }
    assert!(offered > 200, "{offered}");
}
