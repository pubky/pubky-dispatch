//! That the app verifies the signatures of a record it holds once and goes by that at later
//! reads, and what it still refuses.

use serde_json::Value;

use super::*;
use crate::app::records::record_key_of;
use crate::app::{LeaveMode, SharedRecord, UserConfirmed};

/// How many certificates and writes `app` verified since its state was read.
fn verified(app: &App) -> (u64, u64) {
    app.state.checked.verified()
}

async fn list(app: &App) -> Vec<SharedRecord> {
    app.records_of(&items().name).await.unwrap()
}

/// The phone, which holds three records of each of three apps, one of them itself.
async fn phone_with_records(s: &Setup) -> App {
    let mut phone = s.join("phone").await;
    let (mut wallet, mut desktop) = (s.join("wallet").await, s.join("desktop").await);
    for n in 0..9 {
        let writer = match n % 3 {
            0 => &mut phone,
            1 => &mut wallet,
            _ => &mut desktop,
        };
        put_items(writer, &s.target(&format!("n{n}")), &["a"]).await;
    }
    phone.list_collection(&items()).await.unwrap();
    assert_eq!(list(&phone).await.len(), 9);
    phone
}

#[tokio::test]
async fn test_checked_writes_later_lists_verify_nothing() {
    let s = Setup::new();
    let phone = phone_with_records(&s).await;
    let me = phone.app_id();
    drop(phone);
    let mut phone = s.load(me).await.unwrap();
    assert_eq!(verified(&phone), (0, 0));
    let first = list(&phone).await;
    assert_eq!(verified(&phone), (3, 9));
    assert_eq!(list(&phone).await, first);
    for record in &first {
        assert_eq!(
            phone.shared_record(&record.key).await,
            Ok(Some(record.clone()))
        );
    }
    assert_eq!(verified(&phone), (3, 9));
    // A new write is verified, the others aren't again.
    put_items(&mut phone, &s.target("n0"), &["a", "b"]).await;
    list(&phone).await;
    assert_eq!(verified(&phone), (3, 10));
}

/// The app verifies the certificate of a writer once for a whole page.
#[tokio::test]
async fn test_checked_writes_listing_verifies_a_certificate_once() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    for n in 0..5 {
        put_items(&mut wallet, &s.target(&format!("n{n}")), &["a"]).await;
    }
    let mut phone = s.join("phone").await;
    phone.list_collection(&items()).await.unwrap();
    assert_eq!(list(&phone).await.len(), 5);
    assert_eq!(verified(&phone), (1, 5));
}

/// Each byte that a check covers, changed in the row of a write that passed before.
#[tokio::test]
async fn test_checked_writes_changed_row_is_refused() {
    type Change<'a> = &'a dyn Fn(&mut Value);
    fn change(text: &mut Value, at: usize) {
        let mut bytes = text.as_str().unwrap().as_bytes().to_vec();
        bytes[at] = if bytes[at] == b'1' { b'2' } else { b'1' };
        *text = String::from_utf8(bytes).unwrap().into();
    }
    /// The item hash of the operation in `row`.
    fn rehash(row: &mut Value) {
        use pubky_dispatch_core::chain::{ItemType, item_hash};
        let body = row["op"]["body"].as_str().unwrap();
        let op = pubky_dispatch_core::sig::SignedDoc {
            body: pubky_dispatch_core::enc::b64(body.strip_prefix(':').unwrap().as_bytes()),
            sig: row["op"]["sig"].as_str().unwrap().into(),
        };
        let hash = item_hash(ItemType::Op, &op.doc_bytes().unwrap());
        row["item_hash"] = pubky_dispatch_core::enc::b64(&hash).into();
    }

    let s = Setup::new();
    let mut phone = phone_with_records(&s).await;
    let held = list(&phone).await;
    let passed = verified(&phone);
    for record in &held {
        let row = record_key_of(&record.key);
        let stored: Value = phone.reader().get(&row).await.unwrap().unwrap();
        let body = stored["op"]["body"].as_str().unwrap();
        // A digit of the generation it names, so that it still reads.
        let generation = body.find("\"generation\":").unwrap() + "\"generation\":".len();
        let changes: [(&str, Change<'_>); 8] = [
            ("operation", &|row| {
                change(&mut row["op"]["body"], generation)
            }),
            ("operation and hash", &|row| {
                change(&mut row["op"]["body"], generation);
                rehash(row);
            }),
            ("signature", &|row| change(&mut row["op"]["sig"], 0)),
            ("signature and hash", &|row| {
                change(&mut row["op"]["sig"], 0);
                rehash(row);
            }),
            ("certificate", &|row| change(&mut row["cert"]["body"], 300)),
            ("certificate's signature", &|row| {
                change(&mut row["cert"]["sig"], 0);
            }),
            ("item hash", &|row| change(&mut row["item_hash"], 0)),
            ("writer", &|row| change(&mut row["writer"], 0)),
        ];
        for (what, change) in changes {
            let mut changed = stored.clone();
            change(&mut changed);
            assert_ne!(changed, stored, "{what}");
            let mut tx = phone.tx().unwrap();
            tx.put(&row, &changed).unwrap();
            phone.commit(tx).await.unwrap();
            // Twice: a refusal isn't remembered as passed either.
            for _ in 0..2 {
                let read = phone.shared_record(&record.key).await;
                let corrupt = Err(AppError::Store(StoreError::Corrupt));
                assert_eq!(read, corrupt, "{what}");
            }
        }
        let mut tx = phone.tx().unwrap();
        tx.put(&row, &stored).unwrap();
        phone.commit(tx).await.unwrap();
    }
    let before = verified(&phone);
    assert_ne!(before, passed);
    assert_eq!(list(&phone).await, held);
    assert_eq!(verified(&phone), before);
}

/// The row of a write goes with the certificate it was taken with. A renewed one with the same
/// keys verifies it too, and is verified itself; another app's doesn't.
#[tokio::test]
async fn test_checked_writes_row_with_another_certificate_is_verified() {
    let s = Setup::new();
    let mut phone = phone_with_records(&s).await;
    let held = list(&phone).await;
    let (certs, writes) = verified(&phone);
    let me = phone.app_id();
    let record = held.iter().find(|record| record.writer == me).unwrap();
    let other = held.iter().find(|record| record.writer != me).unwrap();
    let row = record_key_of(&record.key);
    let stored: Value = phone.reader().get(&row).await.unwrap().unwrap();
    let others: Value = phone
        .reader()
        .get(&record_key_of(&other.key))
        .await
        .unwrap()
        .unwrap();
    s.w.clock.advance_ms(1_000);
    let renewed = serde_json::to_value(renewal_of(&s, "phone", &["sample-a"]).signed()).unwrap();
    for (cert, passes) in [(renewed, true), (others["cert"].clone(), false)] {
        assert_ne!(cert, stored["cert"]);
        let mut changed = stored.clone();
        changed["cert"] = cert;
        let mut tx = phone.tx().unwrap();
        tx.put(&row, &changed).unwrap();
        phone.commit(tx).await.unwrap();
        let read = phone.shared_record(&record.key).await;
        if passes {
            assert_eq!(read, Ok(Some(record.clone())));
        } else {
            assert_eq!(read, Err(AppError::Store(StoreError::Corrupt)));
        }
    }
    assert_eq!(verified(&phone), (certs + 1, writes + 2));
}

/// The delete an app keeps its copy over is a stored write as well.
#[tokio::test]
async fn test_checked_writes_verify_a_followed_delete_once() {
    let s = Setup::new();
    let mut wallet = s.join("wallet").await;
    let mut phone = s.join("phone").await;
    let target = s.target("n1");
    put_items(&mut wallet, &target, &["a"]).await;
    phone.read_record(&target).await.unwrap();
    let delete = wallet.record_op(&target, None, vec![]).await.unwrap().1;
    s.protocol.has_history.store(true, SeqCst);
    s.w.dispatch.app_op(&app_keys("wallet"), delete).unwrap();
    phone.list_collection(&items()).await.unwrap();
    phone.read_record_fresh(&target).await.unwrap();
    let me = phone.app_id();
    drop(phone);
    let phone = s.load(me).await.unwrap();
    for _ in 0..2 {
        let records = list(&phone).await;
        assert!(records.len() == 1 && records[0].deleted);
        assert_eq!(verified(&phone), (1, 2));
    }
}

/// What was verified goes with the state it belongs to.
#[tokio::test]
async fn test_checked_writes_are_dropped_with_the_state() {
    fn remembered(app: &App) -> String {
        format!("{:?}", app.state.checked)
    }
    const NOTHING: &str = "CheckedWrites(0 certificates, 0 writes)";

    let s = Setup::new();
    let mut phone = phone_with_records(&s).await;
    let held = list(&phone).await;
    assert_ne!(remembered(&phone), NOTHING);
    phone.request_reload();
    phone.ready_local().await.unwrap();
    assert_eq!(remembered(&phone), NOTHING);
    assert_eq!(list(&phone).await, held);
    assert_eq!(verified(&phone), (3, 9));

    let backup = phone.backup().await.unwrap();
    drop(phone);
    let mut phone = Box::pin(s.restore_in_place(&backup)).await.unwrap();
    assert_eq!(remembered(&phone), NOTHING);
    phone.list_collection(&items()).await.unwrap();
    assert_eq!(list(&phone).await.len(), 9);
    assert_ne!(remembered(&phone), NOTHING);
    let now = LeaveMode::Immediate(UserConfirmed::new());
    phone.leave(now).await.unwrap();
    assert_eq!(remembered(&phone), NOTHING);
}
