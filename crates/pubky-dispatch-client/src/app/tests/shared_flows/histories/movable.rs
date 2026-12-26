//! Which records a protocol has to judge before a move (Dispatch spec 10.4 "Moving records").

use std::collections::BTreeMap;

use pubky_dispatch_core::ops::RecordVersion;

use super::moving::{
    MOVE_AFTER, RECORDS, finished_of, held, move_all, paths, put_value, with_finished_records,
};
use super::*;
use crate::app::{FileFill, Finished, SharedRecord};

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
    let movable = app.movable(&["sample.items"], stays).await.unwrap();
    for one in &movable {
        let written = app.last_write_ms(&one.record).await.unwrap();
        assert_eq!(written, Some(one.written_ms));
        assert!(app.may_move_since(one.written_ms));
    }
    movable.iter().map(|one| name(&one.record)).collect()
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
    for one in phone
        .movable(&["sample.items"], &BTreeMap::new())
        .await
        .unwrap()
    {
        assert_eq!(file.add(&one.record), finished.len() == 4);
        finished.push(Finished {
            key: one.record.key,
            version: one.record.version,
            since_ms: 0,
        });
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
    assert_eq!(finish_at(&refuses, &mut phone, &mut run).await, 1);
    assert!(movable(&s, &phone).await.is_empty());
}
