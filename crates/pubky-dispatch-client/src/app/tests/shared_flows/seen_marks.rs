//! The seen marks a backup carries and every restore installs (Dispatch spec 8.2, 12.4 "Seen
//! marks").

use std::collections::BTreeSet;

use super::*;
use crate::app::AppBackup;
use crate::app::records::{SeenMark, seen_key};

/// The size of one mark at the bound.
const FULL: usize = MAX_SEEN_MARK_BYTES;

/// A writer and a reader, separate apps of one identity: the reader holds a mark of
/// `target` once it has read the writer's `items`.
async fn seen(s: &Setup, items: &[&str]) -> (App, App, RecordTarget, [u8; 32]) {
    let mut writer = s.join("writer").await;
    let mut reader = s.join("reader").await;
    let target = s.target("n1");
    let key = writer.record_key(&target).unwrap();
    writer
        .put_record(&target, &value(items), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    (writer, reader, target, key)
}

async fn restore_on(s: &Setup, env: AppEnv, backup: &AppBackup) -> Result<App, AppError> {
    Box::pin(App::restore(
        env,
        s.protocol.clone(),
        World::config(),
        backup,
    ))
    .await
}

async fn fresh(s: &Setup, backup: &AppBackup) -> App {
    restore_on(s, s.env_on(Arc::new(MemoryStore::new())), backup)
        .await
        .unwrap()
}

/// The backup with `edit` applied to its JSON, read back.
fn edited(
    backup: &AppBackup,
    edit: impl FnOnce(&mut serde_json::Value),
) -> Result<AppBackup, AppError> {
    let mut value: serde_json::Value = serde_json::from_slice(&backup.to_bytes().unwrap()).unwrap();
    edit(&mut value);
    AppBackup::from_bytes(&serde_json::to_vec(&value).unwrap())
}

/// Marks of `bytes` each, at `keys`, put in `app`'s store as a read would.
async fn put_marks(app: &mut App, keys: &[[u8; 32]], bytes: usize) {
    put_each(app, keys, &vec![b'm'; bytes]).await;
}

/// `mark` at each of `keys`, put in `app`'s store as a read would.
async fn put_each(app: &mut App, keys: &[[u8; 32]], mark: &[u8]) {
    for chunk in keys.chunks(64) {
        let mut tx = app.tx().unwrap();
        for key in chunk {
            let mark = mark.to_vec();
            tx.put(&seen_key(key), &SeenMark { mark }).unwrap();
        }
        app.commit(tx).await.unwrap();
    }
}

/// `n` record keys whose first byte is `first`, in ascending order.
fn keys(first: u8, n: u16) -> Vec<[u8; 32]> {
    (0..n)
        .map(|i| {
            let mut key = [0; 32];
            key[0] = first;
            key[1..3].copy_from_slice(&i.to_be_bytes());
            key
        })
        .collect()
}

/// The protocols the events tell their marks were incomplete.
fn incomplete(events: &[AppEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            AppEvent::SeenMarksIncomplete { protocol } => Some(protocol.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn test_seen_marks_fresh_restore_checks_a_write_against_the_backup_mark() {
    let s = Setup::new();
    let (mut writer, mut reader, target, key) = seen(&s, &["a", "b"]).await;
    let backup = reader.backup().await.unwrap();
    let mut restored = fresh(&s, &backup).await;
    assert!(incomplete(&restored.take_events()).is_empty());
    writer
        .put_record(&target, &value(&["a"]), vec![])
        .await
        .unwrap();
    restored.refresh_identity().await.unwrap();
    read_on(&mut restored).await;
    assert!(restored.shared_record(&key).await.unwrap().unwrap().flagged);
}

#[tokio::test]
async fn test_seen_marks_fresh_restore_of_an_older_backup_installs_its_mark() {
    let s = Setup::new();
    let (mut writer, mut reader, target, key) = seen(&s, &["a", "b"]).await;
    let older = reader.backup().await.unwrap();
    writer
        .put_record(&target, &value(&["a", "b", "c"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    let restored = fresh(&s, &older).await;
    assert_eq!(
        ids(restored.record_seen(&key).await.unwrap().as_deref()),
        ["a", "b"]
    );
}

#[tokio::test]
async fn test_seen_marks_in_place_replace_the_store_marks_with_the_backup_marks() {
    let s = Setup::new();
    let (mut writer, mut reader, target, key) = seen(&s, &["a"]).await;
    let backup = reader.backup().await.unwrap();
    writer
        .put_record(&target, &value(&["a", "b"]), vec![])
        .await
        .unwrap();
    read_on(&mut reader).await;
    // A mark only the store holds goes with the rest of its state.
    let only_store = keys(5, 1);
    put_marks(&mut reader, &only_store, 3).await;
    drop(reader);
    let restored = restore_on(&s, s.env(), &backup).await.unwrap();
    assert_eq!(
        ids(restored.record_seen(&key).await.unwrap().as_deref()),
        ["a"]
    );
    assert_eq!(restored.record_seen(&only_store[0]).await.unwrap(), None);
}

#[tokio::test]
async fn test_seen_marks_marks_that_dont_fit_are_left_out_and_told() {
    let s = Setup::new();
    let (_, mut reader, _, small) = seen(&s, &["a"]).await;
    // More than one commit takes: the full marks have the higher keys, so the size, not
    // the key, decides which go.
    let full = keys(1, 380);
    let smaller = keys(0, 20);
    put_marks(&mut reader, &full, FULL).await;
    put_marks(&mut reader, &smaller, 60_000).await;
    let backup = reader.backup().await.unwrap();
    assert!(backup.seen_marks_incomplete);
    let carried: Vec<[u8; 32]> = backup.seen_marks.iter().map(|mark| mark.key()).collect();
    let left = full.iter().take_while(|key| !carried.contains(key)).count();
    assert!(left > 0);
    assert_eq!(carried.len(), 401 - left);
    let mut restored = fresh(&s, &backup).await;
    assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    for key in &full[..left] {
        assert_eq!(restored.record_seen(key).await.unwrap(), None);
    }
    for key in full[left..].iter().chain(&smaller).chain([&small]) {
        assert!(restored.record_seen(key).await.unwrap().is_some());
    }
}

#[tokio::test]
async fn test_seen_marks_refuse_a_backup_without_them() {
    let s = Setup::new();
    let (_, mut reader, _, _) = seen(&s, &["a"]).await;
    let backup = reader.backup().await.unwrap();
    for member in ["seen_marks", "seen_marks_incomplete"] {
        let read = edited(&backup, |value| {
            value.as_object_mut().unwrap().remove(member);
        });
        assert!(
            matches!(read, Err(AppError::InvalidData(_))),
            "{member}: {:?}",
            read.err()
        );
    }
    assert!(edited(&backup, |_| {}).is_ok());
}

#[tokio::test]
async fn test_seen_marks_refuse_a_mark_over_the_bound() {
    let s = Setup::new();
    let (_, mut reader, _, _) = seen(&s, &["a"]).await;
    let backup = reader.backup().await.unwrap();
    let over = edited(&backup, |value| {
        value["seen_marks"][0]["mark"]["mark"] =
            json!(pubky_dispatch_core::enc::b64(&vec![b' '; FULL + 1]));
    })
    .unwrap();
    let refused = restore_on(&s, s.env_on(Arc::new(MemoryStore::new())), &over).await;
    assert!(matches!(refused, Err(AppError::InvalidData(_))));
}

/// How a backup's restore is built when the room it leaves is measured.
#[derive(Clone, Copy)]
enum Build {
    Plain,
    Layered,
}

/// The bytes a restore built as a backup's check builds it leaves of the batch an owned
/// store takes, without the backup's marks: the room the rest leaves them.
async fn room_left(app: &mut App, build: Build) -> i64 {
    let backup = match build {
        Build::Plain => app.backup().await.unwrap(),
        Build::Layered => app.backup_layered().await.unwrap(),
    };
    let without = edited(&backup, |value| value["seen_marks"] = json!([])).unwrap();
    let check = match build {
        Build::Plain => crate::app::LayerCheck::SizesOnly,
        Build::Layered => crate::app::LayerCheck::Full,
    };
    let built = Box::pin(App::restore_commit(
        crate::app::for_a_check(&app.env),
        app.protocols.clone(),
        app.config.clone(),
        &without,
        check,
    ))
    .await
    .unwrap();
    let crate::app::Restorable::Ready(restored, tx, ..) = built else {
        panic!("the rest doesn't fit")
    };
    crate::store::MAX_BATCH_BYTES as i64 - tx.size() as i64 - (restored.ns.len() as i64 + 32)
}

/// Duty events of `app` that fill a restore's commit until one built as `build` leaves
/// `left` bytes, give or take one.
async fn fill_to(app: &mut App, build: Build, left: i64) {
    let to = app.protocols.names();
    let keep = |app: &mut App, size: usize| {
        let mut tx = app.tx().unwrap();
        let id = app.state.next_duty;
        app.keep_duty_for(
            &mut tx,
            to.clone(),
            crate::app::events::Duty::MemberChanged {
                protocol: "f".repeat(size),
            },
        )
        .unwrap();
        (tx, id)
    };
    let mut room = room_left(app, build).await;
    while room - left > (5 << 20) {
        let (tx, _) = keep(app, 4 << 20);
        app.commit(tx).await.unwrap();
        room = room_left(app, build).await;
    }
    let mut id = None;
    let mut set = async |app: &mut App, size: i64| -> i64 {
        let (mut tx, new_id) = keep(app, size.max(0) as usize);
        if let Some(old) = id.replace(new_id) {
            tx.delete(&crate::app::state::key::duty(old)).unwrap();
        }
        app.commit(tx).await.unwrap();
        room_left(app, build).await
    };
    let at_zero = set(app, 0).await;
    let guess = at_zero - left;
    let at_guess = set(app, guess).await;
    let slope = ((at_zero - at_guess) / guess.max(1)).max(1);
    let mut size = (at_zero - left) / slope;
    room = set(app, size).await;
    for _ in 0..8 {
        if (room - left).abs() <= 1 {
            return;
        }
        size += (room - left) / slope;
        room = set(app, size).await;
    }
    panic!("the room didn't settle at {left}: {room}");
}

#[tokio::test]
async fn test_seen_marks_never_refuse_or_shrink_a_backup_at_the_edge() {
    // The rest leaves 100 bytes: both kinds of backup are taken with their deny entry, the
    // mark left out, and the backup restores, telling the marks incomplete.
    for build in [Build::Plain, Build::Layered] {
        let s = Setup::new();
        let (_, mut reader, _, key) = seen(&s, &["a"]).await;
        reader.deny(&s.w.bob.public()).await.unwrap();
        let mut tx = reader.tx().unwrap();
        tx.delete(&seen_key(&key)).unwrap();
        reader.commit(tx).await.unwrap();
        fill_to(&mut reader, build, 100).await;
        put_marks(&mut reader, &keys(1, 1), FULL).await;
        let backup = match build {
            Build::Plain => reader.backup().await.unwrap(),
            Build::Layered => reader.backup_layered().await.unwrap(),
        };
        assert!(backup.seen_marks.is_empty());
        assert!(backup.seen_marks_incomplete);
        assert_eq!(backup.peers.denies().len(), 1);
        assert_eq!(backup.peers.left_out(), crate::app::ListsLeftOut::Nothing);
        let mut restored = fresh(&s, &backup).await;
        assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    }
}

#[tokio::test]
async fn test_seen_marks_restores_in_place_then_backups_neither_fail_nor_shrink() {
    // About 2,000 bytes left and 20 marks of 256 KiB: the backup leaves them all out. Three
    // restores in place, then both kinds of backup: none is refused, and the deny entry
    // stays.
    let s = Setup::new();
    let (_, mut reader, _, key) = seen(&s, &["a"]).await;
    reader.deny(&s.w.bob.public()).await.unwrap();
    let mut tx = reader.tx().unwrap();
    tx.delete(&seen_key(&key)).unwrap();
    reader.commit(tx).await.unwrap();
    fill_to(&mut reader, Build::Plain, 2_000).await;
    put_marks(&mut reader, &keys(1, 20), FULL).await;
    let first = reader.backup().await.unwrap();
    assert!(first.seen_marks.is_empty() && first.seen_marks_incomplete);
    drop(reader);
    let mut restored = restore_on(&s, s.env(), &first).await.unwrap();
    for _ in 0..2 {
        drop(restored);
        restored = restore_on(&s, s.env(), &first).await.unwrap();
    }
    let plain = restored.backup().await;
    let layered = restored.backup_layered().await;
    for backup in [plain, layered] {
        let backup = backup.unwrap();
        assert_eq!(backup.peers.denies().len(), 1);
        assert_eq!(backup.peers.left_out(), crate::app::ListsLeftOut::Nothing);
    }
}

#[tokio::test]
async fn test_seen_marks_unreadable_mark_is_left_out_and_told() {
    let s = Setup::new();
    let (_, mut reader, _, key) = seen(&s, &["a"]).await;
    let mut tx = reader.tx().unwrap();
    tx.put_raw(&seen_key(&[9; 32]), b"not a mark".to_vec())
        .unwrap();
    tx.put_raw(
        "hw/not-a-key",
        serde_json::to_vec(&json!({"v": 1})).unwrap(),
    )
    .unwrap();
    reader.commit(tx).await.unwrap();
    let backup = reader.backup().await.unwrap();
    assert!(backup.seen_marks_incomplete);
    assert_eq!(backup.seen_marks.len(), 1);
    let mut restored = fresh(&s, &backup).await;
    assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    assert!(restored.record_seen(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn test_seen_marks_key_that_isnt_text_is_left_out_and_told() {
    // A key under the marks' prefix that isn't text doesn't fail the backup, which a store
    // without marks carried never did: the entry is left out and the marks are incomplete.
    let s = Setup::new();
    let (_, mut reader, _, key) = seen(&s, &["a"]).await;
    let mut tx = reader.tx().unwrap();
    tx.put_raw_bytes(b"hw/\xff".to_vec(), b"x".to_vec())
        .unwrap();
    reader.commit(tx).await.unwrap();
    let backup = reader.backup().await.unwrap();
    assert!(backup.seen_marks_incomplete);
    assert_eq!(backup.seen_marks.len(), 1);
    let mut restored = fresh(&s, &backup).await;
    assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    assert!(restored.record_seen(&key).await.unwrap().is_some());
}

#[tokio::test]
async fn test_seen_marks_corrupt_scan_of_the_marks_leaves_them_out_and_told() {
    // The store reports the marks' scan corrupt, as a host whose integrity check fails on a
    // mark would: both kinds of backup are still taken, as without marks, the marks
    // incomplete, and the restore tells it.
    for layered in [false, true] {
        let s = Setup::new();
        let (_, reader, _, _) = seen(&s, &["a"]).await;
        let id = reader.app_id();
        drop(reader);
        let faulty = Arc::new(crate::store::FaultStore::new(
            Arc::clone(&s.w.store) as Arc<dyn StateStore>,
            crate::store::Fault::None,
        ));
        faulty.fail_scan_with(b"hw/", 0, crate::store::StoreError::Corrupt);
        let mut loaded = App::load(
            s.env_on(Arc::clone(&faulty) as Arc<dyn StateStore>),
            s.protocol.clone(),
            World::config(),
            id,
        )
        .await
        .unwrap();
        let backup = if layered {
            loaded.backup_layered().await.unwrap()
        } else {
            loaded.backup().await.unwrap()
        };
        assert!(backup.seen_marks.is_empty());
        assert!(backup.seen_marks_incomplete);
        let mut restored = fresh(&s, &backup).await;
        assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    }
}

#[tokio::test]
async fn test_seen_marks_backup_holds_only_what_can_fit() {
    // The bound on what the backup holds while it reads the marks: given room for ten marks,
    // a store of two hundred, read page by page, yields at most ten, the smallest, the rest
    // left out and the marks incomplete. The selection never holds more than the room plus
    // one mark, so what a backup holds is bounded by the room for marks, not the store.
    let s = Setup::new();
    let (_, mut reader, _, own) = seen(&s, &["a"]).await;
    let many = keys(1, 200);
    for (i, chunk) in many.chunks(20).enumerate() {
        put_marks(&mut reader, chunk, 1_000 + i * 10).await;
    }
    // Every mark here takes at least 1,000 bytes as written, so 11,000 holds at most ten.
    let (carried, incomplete) =
        crate::app::seen_marks::carry_within(&reader.reader(), 11_000, &BTreeSet::new())
            .await
            .unwrap();
    assert!(incomplete);
    // The reader's own small mark of `a` fits besides the ten.
    let others: Vec<[u8; 32]> = carried
        .iter()
        .map(|mark| mark.key())
        .filter(|key| *key != own)
        .collect();
    assert!(others.len() <= 10, "{}", others.len());
    assert!(!others.is_empty());
    let smallest: std::collections::BTreeSet<[u8; 32]> = many[..20].iter().copied().collect();
    assert!(others.iter().all(|key| smallest.contains(key)));
}

#[tokio::test]
async fn test_seen_marks_backup_selects_across_scan_pages() {
    // The smallest marks lie past the first two scan pages: a backup that stopped after a
    // page would miss them. Room for the small ones and none of the large ones keeps
    // exactly the small ones, wherever the scan finds them.
    let s = Setup::new();
    let (_, mut reader, _, own) = seen(&s, &["a"]).await;
    let large = keys(1, 1_050);
    // A first byte of 0xcc encodes as `z`, the last character the store's keys sort by.
    let small = keys(0xcc, 50);
    let before = large
        .iter()
        .filter(|key| seen_key(key) < seen_key(&small[0]))
        .count();
    assert!(before >= 2 * 512, "the small marks start past two pages");
    put_marks(&mut reader, &large, 10_000).await;
    put_marks(&mut reader, &small, 10).await;
    let (carried, incomplete) =
        crate::app::seen_marks::carry_within(&reader.reader(), 15_000, &BTreeSet::new())
            .await
            .unwrap();
    assert!(incomplete);
    let kept: std::collections::BTreeSet<[u8; 32]> = carried
        .iter()
        .map(|mark| mark.key())
        .filter(|key| *key != own)
        .collect();
    assert_eq!(kept, small.iter().copied().collect());
}

#[tokio::test]
async fn test_seen_marks_refuse_one_record_marked_twice() {
    let s = Setup::new();
    let (_, mut reader, _, _) = seen(&s, &["a"]).await;
    let backup = reader.backup().await.unwrap();
    let twice = edited(&backup, |value| {
        let first = value["seen_marks"][0].clone();
        value["seen_marks"].as_array_mut().unwrap().push(first);
    })
    .unwrap();
    let refused = restore_on(&s, s.env_on(Arc::new(MemoryStore::new())), &twice).await;
    assert!(
        matches!(refused, Err(AppError::InvalidData(_))),
        "{:?}",
        refused.err()
    );
}

#[tokio::test]
async fn test_seen_marks_restore_in_place_with_less_room_leaves_out_and_tells() {
    // A complete backup restored in place onto a store whose live duties leave less room
    // than the backup's own check had: the restore itself leaves marks out and tells it.
    let s = Setup::new();
    let (_, mut reader, _, _) = seen(&s, &["a"]).await;
    let marked = keys(1, 3);
    put_marks(&mut reader, &marked, 60_000).await;
    let backup = reader.backup().await.unwrap();
    assert!(!backup.seen_marks_incomplete);
    fill_to(&mut reader, Build::Plain, 100_000).await;
    drop(reader);
    let mut restored = restore_on(&s, s.env(), &backup).await.unwrap();
    assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    let mut kept = 0;
    for key in &marked {
        if restored.record_seen(key).await.unwrap().is_some() {
            kept += 1;
        }
    }
    assert!(kept < marked.len(), "{kept}");
}

#[tokio::test]
async fn test_seen_marks_restore_out_of_space_with_marks_goes_ahead_without_them() {
    // The store is out of space for the restore's commit with the marks: the restore is
    // taken without them, as before backups carried marks, and tells the marks incomplete.
    let s = Setup::new();
    let (_, mut reader, _, key) = seen(&s, &["a"]).await;
    let backup = reader.backup().await.unwrap();
    assert!(!backup.seen_marks.is_empty());
    let faulty = Arc::new(crate::store::FaultStore::new(
        Arc::new(MemoryStore::new()),
        crate::store::Fault::None,
    ));
    faulty.fail_put_once_with(b"hw/", crate::store::StoreError::Full);
    let mut restored = restore_on(
        &s,
        s.env_on(Arc::clone(&faulty) as Arc<dyn StateStore>),
        &backup,
    )
    .await
    .unwrap();
    assert_eq!(incomplete(&restored.take_events()), ["sample"]);
    assert_eq!(restored.record_seen(&key).await.unwrap(), None);
}

/// A protocol with a collection of its own and nothing else. It leaves its rows and marks that
/// start with [`Other::UNNEEDED`] out of a backup.
struct Other;

impl Other {
    const UNNEEDED: &[u8] = b"unneeded";
}

impl Protocol for Other {
    fn name(&self) -> String {
        "other".into()
    }

    fn leave_out_of_backup(
        &self,
        _: &AppCert,
        state: &mut Vec<crate::store::KeyValue>,
        marks: &[([u8; 32], &[u8])],
        _: &dyn Fn(&[u8]) -> [u8; 32],
    ) -> BTreeSet<[u8; 32]> {
        state.retain(|(_, value)| !value.starts_with(Self::UNNEEDED));
        let unneeded = marks
            .iter()
            .filter(|(_, mark)| mark.starts_with(Self::UNNEEDED));
        unneeded.map(|(key, _)| *key).collect()
    }

    fn collections(&self) -> Vec<Collection> {
        vec![Collection::new(
            "other.items",
            Policy::new("other-a", &["other-a"]),
        )]
    }

    fn has_keys(&self, _: &str) -> bool {
        false
    }

    fn sent_between_own_apps(&self, _: &str) -> bool {
        false
    }

    fn check_scopes(&self, _: &Message, _: &AppCert, _: &AppCert) -> Result<(), String> {
        Err("other: takes no messages".into())
    }

    fn accepts(&self, _: &AppCert) -> Vec<String> {
        Vec::new()
    }

    fn check_body(&self, _: &crate::app::ReceivedMessage) -> Result<(), String> {
        Err("other: takes no messages".into())
    }

    fn resend_needed(
        &self,
        _: &crate::app::ResendNeeded,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        Ok(Vec::new())
    }

    fn missed(
        &self,
        _: &crate::app::MissedEntries,
    ) -> Result<Vec<LocalWrite>, crate::app::StoreFailure> {
        Ok(Vec::new())
    }
}

#[tokio::test]
async fn test_seen_marks_incomplete_is_for_the_protocol_it_names() {
    let s = Setup::new();
    let (_, mut reader, _, _) = seen(&s, &["a"]).await;
    let backup = edited(&reader.backup().await.unwrap(), |value| {
        value["seen_marks_incomplete"] = json!(true);
    })
    .unwrap();
    drop(reader);
    let mut restored = Box::pin(App::restore(s.env(), both(&s), World::config(), &backup))
        .await
        .unwrap();
    let events = restored.take_events();
    let told: Vec<&AppEvent> = events
        .iter()
        .filter(|event| matches!(event, AppEvent::SeenMarksIncomplete { .. }))
        .collect();
    assert_eq!(told.len(), 2);
    for event in told {
        let AppEvent::SeenMarksIncomplete { protocol } = event else {
            unreachable!()
        };
        for name in ["sample", "other"] {
            assert_eq!(restored.event_is_for(event, name), name == protocol);
        }
    }
}

fn both(s: &Setup) -> crate::app::ProtocolSet {
    crate::app::ProtocolSet::new(vec![
        s.protocol.clone() as Arc<dyn Protocol>,
        Arc::new(Other) as Arc<dyn Protocol>,
    ])
    .unwrap()
}

/// Restores `reader` in place with [`Other`] beside its protocol, which then holds one row it
/// needs and one it doesn't, and one mark of each kind at `needed` and `unneeded`.
async fn with_unneeded(s: &Setup, mut reader: App, needed: [u8; 32], unneeded: [u8; 32]) -> App {
    let backup = reader.backup_layered().await.unwrap();
    drop(reader);
    let mut app = Box::pin(App::restore(s.env(), both(s), World::config(), &backup))
        .await
        .unwrap();
    let rows = [
        (&b"a"[..], &b"needed"[..], needed),
        (b"b", Other::UNNEEDED, unneeded),
    ];
    for (key, value, record) in rows {
        let row = LocalWrite::Put {
            key: key.to_vec(),
            value: value.to_vec(),
        };
        app.protocol_commit("other", &[row]).await.unwrap();
        let mut tx = app.tx().unwrap();
        let mark = value.to_vec();
        tx.put(&seen_key(&record), &SeenMark { mark }).unwrap();
        app.commit(tx).await.unwrap();
    }
    app
}

#[tokio::test]
async fn test_seen_marks_a_protocol_leaves_out_are_neither_carried_nor_told() {
    let s = Setup::new();
    let (_, reader, _, key) = seen(&s, &["a"]).await;
    let (needed, unneeded) = ([5; 32], [6; 32]);
    let mut app = with_unneeded(&s, reader, needed, unneeded).await;
    let backup = app.backup_layered().await.unwrap();
    assert!(!backup.seen_marks_incomplete);
    let carried: BTreeSet<[u8; 32]> = backup.seen_marks.iter().map(|mark| mark.key()).collect();
    assert_eq!(carried, BTreeSet::from([key, needed]));
    // The store keeps what the backup leaves out.
    assert!(app.record_seen(&unneeded).await.unwrap().is_some());
    assert_eq!(app.protocol_scan("other", b"").await.unwrap().len(), 2);
    // Nor does a plain backup, without the protocols' layers, leave anything out.
    assert_eq!(app.backup().await.unwrap().seen_marks.len(), 3);
    drop(app);
    let env = s.env_on(Arc::new(MemoryStore::new()));
    let mut restored = Box::pin(App::restore(env, both(&s), World::config(), &backup))
        .await
        .unwrap();
    assert!(incomplete(&restored.take_events()).is_empty());
    assert_eq!(restored.record_seen(&unneeded).await.unwrap(), None);
    for record in [key, needed] {
        assert!(restored.record_seen(&record).await.unwrap().is_some());
    }
    let rows = restored.protocol_scan("other", b"").await.unwrap();
    assert_eq!(rows, [(b"a".to_vec(), b"needed".to_vec())]);
}

#[tokio::test]
async fn test_seen_marks_left_out_by_a_protocol_dont_hide_one_that_cant_be_read() {
    let s = Setup::new();
    let (_, reader, _, _) = seen(&s, &["a"]).await;
    let mut app = with_unneeded(&s, reader, [5; 32], [6; 32]).await;
    let mut tx = app.tx().unwrap();
    tx.put_raw(&seen_key(&[9; 32]), b"not a mark".to_vec())
        .unwrap();
    app.commit(tx).await.unwrap();
    let backup = app.backup_layered().await.unwrap();
    assert!(backup.seen_marks_incomplete);
    assert_eq!(backup.seen_marks.len(), 2);
    drop(app);
    let env = s.env_on(Arc::new(MemoryStore::new()));
    let mut restored = Box::pin(App::restore(env, both(&s), World::config(), &backup))
        .await
        .unwrap();
    assert_eq!(incomplete(&restored.take_events()), ["sample", "other"]);
}

#[tokio::test]
async fn test_seen_marks_a_protocol_leaves_out_make_room_for_others() {
    // The largest marks go first, so beside as many unneeded ones as fit, each a byte smaller,
    // not one needed mark of the full size does.
    let most = usize::try_from(crate::store::MAX_BATCH_BYTES).unwrap() / FULL;
    let fit = u16::try_from(most - 1).unwrap();
    for (needed, all_fit) in [(1, true), (fit + 5, false)] {
        let s = Setup::new();
        let (_, reader, _, _) = seen(&s, &["a"]).await;
        let mut app = with_unneeded(&s, reader, [5; 32], [6; 32]).await;
        let (needed, unneeded) = (keys(1, needed), keys(2, fit));
        let mut mark = Other::UNNEEDED.to_vec();
        mark.resize(FULL - 1, b'm');
        put_marks(&mut app, &needed, FULL).await;
        put_each(&mut app, &unneeded, &mark).await;
        let carried = |backup: &AppBackup| -> BTreeSet<[u8; 32]> {
            backup.seen_marks.iter().map(|mark| mark.key()).collect()
        };
        let plain = app.backup().await.unwrap();
        assert!(plain.seen_marks_incomplete);
        assert!(needed.iter().all(|key| !carried(&plain).contains(key)));

        let backup = app.backup_layered().await.unwrap();
        assert_eq!(backup.seen_marks_incomplete, !all_fit);
        let held = carried(&backup);
        assert!(unneeded.iter().all(|key| !held.contains(key)));
        let full = needed.iter().filter(|key| held.contains(*key)).count();
        if all_fit {
            assert_eq!(full, needed.len());
        } else {
            // The rest of the restore's commit takes the room of one at most.
            assert!(
                full < needed.len() && full + 1 >= usize::from(fit),
                "{full}"
            );
        }

        // Restored from its own store, the app holds the same marks as from the backup.
        let me = app.app_id();
        drop(app);
        let mut restored = Box::pin(App::restore_from_store(
            s.env(),
            both(&s),
            World::config(),
            me,
        ))
        .await
        .unwrap();
        let told = incomplete(&restored.take_events());
        assert_eq!(told.is_empty(), all_fit);
        for key in needed.iter().chain(&unneeded).chain(&[[5; 32], [6; 32]]) {
            let kept = restored.record_seen(key).await.unwrap().is_some();
            assert_eq!(kept, held.contains(key));
        }
    }
}
