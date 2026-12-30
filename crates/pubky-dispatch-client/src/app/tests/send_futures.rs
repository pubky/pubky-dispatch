//! The app's public futures are `Send`, so a host can run them on a multi-threaded runtime.
//! A future that holds a value that isn't `Send` across an await stops this file compiling,
//! as one that loses `Sync` does where it had it.

use pubky_dispatch_core::message::MessagePlaintext;
use serde_json::Map;

use super::*;
use crate::app::{
    AppBackup, LeaveMode, OutgoingMessage, PeerAnswer, PeerWork, RecordTarget, ReplyGrantOnRelease,
    StepAnswer, StepAsk, WaitingCalls,
};

fn assert_send<T: Send>(_: &T) {}

/// Each future is made and dropped, never polled: the check is the compiler's.
fn futures_are_send(
    app: &mut App,
    env: AppEnv,
    protocol: Arc<dyn Protocol>,
    backup: &AppBackup,
    request: JoinRequest,
    plaintext: &MessagePlaintext,
    record: &RecordTarget,
) {
    assert_send(&app.receive(None));
    assert_send(&app.receive_until_called(&WaitingCalls::default()));
    assert_send(&app.check_for_move());
    assert_send(&app.follow_provider());
    assert_send(&app.refresh_identity());
    assert_send(&app.read_claim_and_identity(&[0; 32]));
    assert_send(&app.read_at_once(&[], true));
    assert_send(&app.read_record_claim_and_identity(record, &[0; 32], |_| true));
    assert_send(&app.fetch_key_bundle());
    assert_send(&app.list_collections());
    assert_send(&app.flush_cursor());
    assert_send(&app.finish_leave());
    assert_send(&app.backup_layered());
    assert_send(&app.set_protocol_member("sample", Some(Map::new()), None));
    assert_send(&app.renew_record("sample", None));
    assert_send(&app.update_accepts());
    assert_send(&app.publish_record());
    assert_send(&app.forget_processed("sample", [0; 32], "", &[]));
    assert_send(&app.flush_outbox());
    assert_send(&app.send_kept_batches());
    assert_send(&app.queue_again(""));
    assert_send(&app.outbox_delivery(""));
    assert_send(&app.listing_owed());
    assert_send(&app.send(OutgoingMessage::new([0; 32], "sample.note", Map::new())));
    assert_send(&app.queue_stored(plaintext, ReplyGrantOnRelease::IfOwed, true));
    assert_send(&app.hold_queued(&[0; 32]));
    assert_send(&app.release_queued(&[0; 32]));
    assert_send(&app.held_counterparties());
    assert_send(&app.hold_message("sample", ""));
    assert_send(&app.release_message("sample", "", ReplyGrantOnRelease::IfOwed));
    assert_send(&app.release_restore_hold("sample", "", ReplyGrantOnRelease::Withheld));
    assert_send(&app.held_messages("sample"));
    assert_send(&app.restore_held_messages("sample"));
    assert_send(&app.withdraw_queued(&[0; 32]));
    assert_send(&app.leave(LeaveMode::TwoStep));
    assert_send(&App::load(
        env.clone(),
        Arc::clone(&protocol),
        AppConfig::default(),
        [0; 16],
    ));
    assert_send(&App::join(
        env.clone(),
        Arc::clone(&protocol),
        AppConfig::default(),
        request,
    ));
    assert_send(&App::restore(env, protocol, AppConfig::default(), backup));
}

fn peer_futures_are_send(
    app: &mut App,
    work: &PeerWork,
    ask: StepAsk,
    answer: StepAnswer,
    directory: PeerAnswer,
) {
    assert_send(&app.flush_outbox_apart());
    assert_send(&app.flush_message_apart(""));
    assert_send(&app.flush_message_at_once(""));
    assert_send(&app.peer_step(work, Some(answer)));
    assert_send(&ask.ask());
    assert_send(&app.ask_peer_directory(&[0; 32]));
    assert_send(&app.take_peer_directory(directory));
    assert_send(&app.peer_certificates(&[0; 32]));
}

fn assert_sync<T: Sync>(_: &T) {}

/// The futures that are `Sync` as well, made and dropped, never polled: one boxed on the
/// way as `dyn Future` would lose it, so a host whose bound asks `Sync` keeps it.
fn futures_are_sync(
    app: &mut App,
    env: AppEnv,
    protocol: Arc<dyn Protocol>,
    plaintext: &MessagePlaintext,
) {
    assert_sync(&app.withdraw_queued(&[0; 32]));
    assert_sync(&app.withdraw_message("sample", ""));
    assert_sync(&app.withdraw_unsent_message("sample", ""));
    assert_sync(&app.forget_processed("sample", [0; 32], "", &[]));
    assert_sync(&app.listing_owed());
    assert_sync(&app.queue_stored(plaintext, ReplyGrantOnRelease::IfOwed, true));
    assert_sync(&app.hold_queued(&[0; 32]));
    assert_sync(&app.release_queued(&[0; 32]));
    assert_sync(&app.held_counterparties());
    assert_sync(&app.hold_message("sample", ""));
    assert_sync(&app.release_message("sample", "", ReplyGrantOnRelease::IfOwed));
    assert_sync(&app.release_restore_hold("sample", "", ReplyGrantOnRelease::Withheld));
    assert_sync(&app.held_messages("sample"));
    assert_sync(&app.restore_held_messages("sample"));
    assert_sync(&App::load(env, protocol, AppConfig::default(), [0; 16]));
}

#[test]
fn test_send_futures_of_the_app_that_are_sync_stay_sync() {
    let _ = futures_are_sync as fn(&mut App, AppEnv, Arc<dyn Protocol>, &MessagePlaintext);
}

#[test]
fn test_send_futures_of_the_app_are_send() {
    let _ = futures_are_send
        as fn(
            &mut App,
            AppEnv,
            Arc<dyn Protocol>,
            &AppBackup,
            JoinRequest,
            &MessagePlaintext,
            &RecordTarget,
        );
    let _ = peer_futures_are_send as fn(&mut App, &PeerWork, StepAsk, StepAnswer, PeerAnswer);
}
