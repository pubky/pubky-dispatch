//! Outbox entries as earlier builds of format 3 stored them: each still opens, from the store
//! and from a backup, and its message is still sent.

use super::*;

/// A queued message, never tried.
const PLAIN: &str = include_str!("stored/outbox.json");
/// The same, with members this build doesn't read: a record write to follow the acceptance.
const WITH_RECORD: &str = include_str!("stored/outbox_with_record.json");

fn stored(entry: &str) -> (Value, String) {
    let stored: Value = serde_json::from_str(entry).unwrap();
    let msg_id = stored["d"]["msg_id"].as_str().unwrap().to_owned();
    (stored["d"].clone(), msg_id)
}

/// Flush `app`, and check that each message in `ids` is delivered once, that nothing of it is
/// left to do, and that nothing else is written or told.
async fn assert_sent_once(p: &Pair, app: &mut App, ids: &[String]) {
    let mut done = app.flush_outbox().await.unwrap().done;
    done.sort();
    let mut expected = ids.to_vec();
    expected.sort();
    assert_eq!(done, expected);
    for msg_id in ids {
        assert!(matches!(
            app.delivery(msg_id).await.unwrap(),
            Some(Delivery::Accepted { .. })
        ));
        assert!(app.outbox_record(msg_id).await.is_none());
    }
    assert_eq!(
        p.bob.dispatch().entries_from(&p.alice.identity().public()),
        ids.len()
    );
    assert!(p.alice.dispatch().lock().shared.records.is_empty());
    assert!(app.unacknowledged_events().await.unwrap().is_empty());
}

#[tokio::test]
async fn test_stored_outbox_entry_opens_and_is_sent() {
    for entry in [PLAIN, WITH_RECORD] {
        let (_, msg_id) = stored(entry);
        let p = Pair::new();
        let protocol = ApiProtocol::new(Mode::Plain);
        let (mut wallet, _shop, store) = wallet_on_a_fault_store(&p, &protocol).await;
        let app_id = wallet.app_id();
        let mut tx = wallet.tx().unwrap();
        tx.put_raw(&format!("out/{msg_id}"), entry.as_bytes().to_vec())
            .unwrap();
        wallet.commit(tx).await.unwrap();
        drop(wallet);
        let env = p.env(&p.alice, Arc::clone(&store) as Arc<dyn StateStore>);
        let mut loaded = App::load(env, protocol.clone(), config(), app_id)
            .await
            .unwrap();
        assert!(loaded.outbox_record(&msg_id).await.unwrap().delivery_owed());
        assert_sent_once(&p, &mut loaded, &[msg_id]).await;
    }
}

#[tokio::test]
async fn test_stored_outbox_entries_in_a_backup_restore_and_are_sent() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let (mut wallet, _shop, _store) = wallet_on_a_fault_store(&p, &protocol).await;
    let backup = wallet.backup().await.unwrap().to_bytes().unwrap();
    drop(wallet);
    let mut backup: Value = serde_json::from_slice(&backup).unwrap();
    let (plain, first) = stored(PLAIN);
    let (with_record, second) = stored(WITH_RECORD);
    backup["outbox"] = json!([plain, with_record]);
    let backup = AppBackup::from_bytes(&serde_json::to_vec(&backup).unwrap()).unwrap();
    let mut restored = restored_wallet(&p, &protocol, &backup).await;
    let mut held = restored.restore_held_messages("sample").await.unwrap();
    held.sort();
    let mut ids = vec![first, second];
    ids.sort();
    assert_eq!(held, ids);
    release_held(&mut restored, "sample").await;
    let told = restored.unacknowledged_events().await.unwrap();
    assert_eq!(held_at_restore(&told), vec![ids.clone()]);
    restored
        .ack_events(told.last().unwrap().id().unwrap())
        .await
        .unwrap();
    assert_sent_once(&p, &mut restored, &ids).await;
}

/// An entry is written with every member the released readers of a backup require.
#[tokio::test]
async fn test_stored_outbox_entry_keeps_its_required_members() {
    let p = Pair::new();
    let protocol = ApiProtocol::new(Mode::Plain);
    let (mut wallet, _shop, _store) = wallet_on_a_fault_store(&p, &protocol).await;
    let msg_id = wallet.queue(Pair::note(&p.bob, "hello")).await.unwrap();
    let written = serde_json::to_value(wallet.outbox_record(&msg_id).await.unwrap()).unwrap();
    let (earlier, _) = stored(PLAIN);
    for (member, value) in earlier.as_object().unwrap() {
        // A member that holds null can be absent: an optional one reads the same.
        assert!(value.is_null() || written.get(member).is_some(), "{member}");
    }
    assert_eq!(written["record_done"], json!(false));
}
