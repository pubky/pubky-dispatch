//! A store and a backup written by a client of the same schema that had no histories yet: it kept
//! copies over deletes, but no index, and moved nothing.

use super::*;
use crate::app::AppBackup;
use crate::app::tests::own_store::{Entries, entries, put_back};

/// Both, of the sample app "phone" with its test keys, as that client wrote them after it read the
/// deletes of the records `read`, `waiting` (sealed under a key it doesn't hold), `undated` (which
/// nothing dates, under a certificate renewed since) and `gone` (never read live), found `unlisted`
/// missing from a listing, and read `live`.
const WRITTEN: &str = include_str!("without_histories.json");

fn written() -> (Entries, AppBackup) {
    let written: serde_json::Value = serde_json::from_str(WRITTEN).unwrap();
    let rows = written["rows"].as_object().unwrap();
    let bytes = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
    let rows = rows
        .iter()
        .map(|(key, value)| (key.clone().into_bytes(), bytes(value)));
    let backup = AppBackup::from_bytes(&bytes(&written["backup"])).unwrap();
    (rows.collect(), backup)
}

/// Every record reads as before, no row of the store changes but the one that lists the
/// collections, and those of a history are absent.
/// What moved can't be told yet: the app read past a history record, if there was one, and owes a
/// listing. Until then a run has nothing to do.
#[tokio::test]
async fn test_history_opens_a_store_from_before_histories() {
    let s = with_history();
    let id = app_keys("phone").app_id_bytes();
    let (rows, _) = written();
    let store = put_back(&rows, &id);
    let env = s.env_on(Arc::clone(&store) as Arc<dyn StateStore>);
    let mut app = App::load(env, s.protocol.clone(), World::config(), id)
        .await
        .unwrap();
    let opened = entries(&store, &id);
    let known = crate::app::state::key::COLLECTIONS.as_bytes();
    for (key, value) in rows.iter().filter(|(key, _)| key != known) {
        let row = opened.iter().find(|(name, _)| name == key);
        let name = String::from_utf8_lossy(key);
        assert_eq!(row.map(|(_, value)| value), Some(value), "{name}");
    }
    assert!(app.reader().scan_raw("hist").await.unwrap().is_empty());
    for (natural, deleted, not_taken) in [
        ("live", false, false),
        ("read", true, false),
        ("unlisted", true, false),
        ("waiting", false, true),
        ("undated", false, true),
    ] {
        let key = app.record_key(&s.target(natural)).unwrap();
        let record = app.shared_record(&key).await.unwrap().unwrap();
        assert_eq!(ids(record.content.value()), [natural]);
        assert_eq!(
            (record.deleted, record.not_taken),
            (deleted, not_taken),
            "{natural}"
        );
        assert!(!record.flagged, "{natural}");
    }
    let gone = app.record_key(&s.target("gone")).unwrap();
    let gone = app.shared_record(&gone).await.unwrap().unwrap();
    assert_eq!(gone.content, RecordContent::Deleted);
    let care = app.records_needing_care(&items().name).await.unwrap();
    assert_eq!(care.len(), 4);

    let all = [
        "live", "read", "unlisted", "waiting", "undated", "gone", "never",
    ];
    for natural in all {
        assert_eq!(moved(&s, &app, natural).await, MOVED_LATER, "{natural}");
    }
    assert_eq!(background(&s, &mut app).await, 0);
    assert_eq!(app.alarm(), None);
    let care = app.records_needing_care(&items().name).await.unwrap();
    assert_eq!(care.len(), 4, "each copy stays");
}

/// A backup carries no records. The restored app reads them, and the history record, from the
/// service.
#[tokio::test]
async fn test_history_restores_a_backup_from_before_histories() {
    let s = with_history();
    let (_, backup) = written();
    let app = App::restore(s.env(), s.protocol.clone(), World::config(), &backup)
        .await
        .unwrap();
    assert_eq!(app.app_id(), app_keys("phone").app_id_bytes());
    assert_eq!(moved(&s, &app, "live").await, MOVED_LATER);
    assert!(app.scope_key(1, "sample-a").is_some());
    assert_eq!(app.alarm(), None);
}

/// An app of the earlier client and one that moves records, side by side: the earlier one shows the
/// record as deleted and keeps its copy. Updated, it finds the record in its file, and only then
/// lets the copy go.
#[tokio::test]
async fn test_history_is_taken_up_by_an_app_that_kept_copies_before() {
    let s = with_history();
    let earlier = Arc::new(ItemsProtocol::default());
    earlier.has_history.store(true, SeqCst);
    let request = s.approve(&app_keys("phone"), &ALL_PERMISSIONS);
    let mut phone = App::join(s.env(), earlier, World::config(), request)
        .await
        .unwrap();
    let mut tablet = joined(&s, "tablet").await;
    let first = s.target("first");
    let live = value(&["first"]);
    tablet.put_record(&first, &live, vec![]).await.unwrap();
    phone.receive(None).await.unwrap();
    let file = move_record(&s, &mut tablet, "first", &["first"]).await;
    phone.receive(None).await.unwrap();
    let key = phone.record_key(&first).unwrap();
    let kept = phone.shared_record(&key).await.unwrap().unwrap();
    assert!(kept.deleted && !kept.flagged);
    assert_eq!(ids(kept.content.value()), ["first"]);

    let me = phone.app_id();
    drop(phone);
    let mut phone = App::load(s.env(), s.protocol.clone(), World::config(), me)
        .await
        .unwrap();
    let copy = phone.shared_record(&key).await.unwrap().unwrap();
    assert_eq!(copy, kept);
    phone.receive(None).await.unwrap();
    background(&s, &mut phone).await;
    assert_eq!(moved(&s, &phone, "first").await, Moved::Listed(vec![file]));
    assert_eq!(phone.shared_record(&key).await.unwrap(), None);
    let found = look_up(&s, &phone, &["first"]).await;
    assert_eq!(found, [Found::Values(vec![live])]);
    assert_eq!(phone.alarm(), None);
}
