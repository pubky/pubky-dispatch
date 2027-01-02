//! Honest flows: what the real signer and the real app do when nothing goes wrong, each
//! written once and run in a [`World`] of either kind.
//!
//! A flow returns an error only where it should succeed against any Dispatch. What a party
//! returned or raised goes into the trace with [`World::outcome`], so the two runs are
//! compared on it too.
//!
//! [`FLOWS`] names every flow, and [`flow_of`] says which flow sends each call the service
//! routes.

mod admission;
mod awaiting;
mod claim;
mod collections;
mod connect;
mod enrollment;
mod epochs;
mod erasure;
mod full_limits;
mod grants;
mod handover;
mod installs;
mod join;
mod lagging;
mod lists;
mod messaging;
mod notice;
mod own_record;
mod pages;
mod permanent;
mod protocols;
mod push;
mod records;
mod recovery;
mod reduction;
mod removal;
mod renewal;
mod restore;
mod retention;
mod retries;
mod revocations;
mod superseded;
mod sweeps;
mod upload;
mod waiting;
mod watching;

use std::future::Future;
use std::pin::Pin;

pub use pubky_dispatch::http::route::CALLS;
use pubky_dispatch::http::route::Call;

/// Assert that `run_here(backend, ...)` succeeded, requiring `Some(_)` for
/// [`crate::Backend::Scripted`] and permitting `Ok(None)` for [`crate::Backend::Service`] when
/// no test database is configured (`PUBKY_DISPATCH_REQUIRE_DB` is still enforced by
/// [`crate::service::database_configured`], which returns `Err` when required).
#[cfg(test)]
pub(crate) fn assert_run_ok(
    backend: crate::Backend,
    result: Result<Option<crate::trace::Trace>, crate::HarnessError>,
    context: impl std::fmt::Display,
) {
    match result {
        Ok(Some(_)) => {}
        Ok(None) if backend == crate::Backend::Service => {}
        other => panic!("{context}: {other:?}"),
    }
}

pub use admission::{deny_list, invite_code};
pub use awaiting::{awaiting_current_key, awaiting_key};
pub use claim::claim;
pub use collections::two_collections;
pub use connect::{
    connect_request, connect_request_full, connect_request_recovered,
    connect_request_recovered_in_place, connect_request_turned_off,
};
pub use enrollment::enrollment;
pub use epochs::{
    epochs_three_readers, joined_in_a_stopped_rotation, rotation_given_up, third_epoch,
};
pub use erasure::{
    erasure, erasure_answer_lost, erasure_enrolled_again, erasure_outcome,
    erasure_outcome_answer_lost, erasure_unavailable_before_authorization,
};
pub use full_limits::full_limits;
pub use grants::{grant_paths_decline_refused, grant_paths_declined};
pub use handover::{hand_over, hand_over_abort_late, hand_over_aborted, hand_over_take_over_late};
pub use installs::{
    publication_other_document, publication_repaired, signer_key_recovery_after_a_racer,
    signer_key_recovery_backup_gone, signer_new_install, signer_records_behind,
    signer_restore_revocation, signer_restore_undelivered, signer_two_installs_race,
};
pub use join::join;
pub use lagging::{lagging_app, missed_item, unreadable_after_revoke};
pub use lists::lists_without_read;
pub use messaging::messaging;
pub use notice::{
    notice_account_lost, notice_behind, notice_fork, notice_kept_batch,
    notice_kept_batches_recovered, notice_mark_lost, notice_retired,
};
pub use own_record::own_record;
pub use pages::pages;
pub use permanent::permanent_records;
pub use protocols::{protocol_deny_barrier, protocol_retry_after_deny, two_protocols};
pub use push::push_registration;
pub use records::records;
pub use recovery::{
    provider_loss, provider_loss_in_place, provider_loss_in_place_restored,
    provider_loss_in_place_sender, provider_loss_refusals_in_transit, provider_loss_refused,
    provider_loss_restored, provider_loss_revocation_meanwhile, provider_loss_same_origin_refused,
    provider_loss_sender_admitted,
};
pub use reduction::{reduction_unpublished, renewal_drops_scope};
pub use removal::{departure, revocation, revocation_held};
pub use renewal::{renewal, renewed_twice};
pub use restore::restore;
pub use retention::behind_a_checkpoint;
pub use retries::{
    app_retries, append_retry, claim_and_read_retries, claim_retries, removal_retries,
    signer_retries,
};
pub use revocations::{departure_time, revocation_cleanup, revocation_times, revocation_unread};
pub use superseded::superseded_writes_read_late;
pub use sweeps::{deleted_key_forgotten, invite_codes_swept};
pub use upload::{
    recovery_upload_claim, recovery_upload_deny_only, recovery_upload_records,
    recovery_upload_refused, recovery_upload_slots_before_the_loss,
};
pub use waiting::{
    waiting_read, waiting_read_erased, waiting_read_recovered, waiting_read_revoked,
    waiting_through_a_handle,
};
pub use watching::watching;

use crate::{FlowResult, World};

/// The origin of the flows' Dispatch: the one the scripted Dispatch enrolls at.
pub const ORIGIN: &str = pubky_dispatch_client::testing::DISPATCH_ORIGIN;

/// The time a flow lets pass between its steps: not a whole number of seconds, so each step
/// has its own time and a time cut to the second, or taken from the wrong step, shows.
pub const STEP_MS: u64 = 61_250;

/// A flow, as a plain function.
pub type Flow = for<'a> fn(&'a World) -> Pin<Box<dyn Future<Output = FlowResult> + 'a>>;

/// Every flow, by the name the allowed-differences list and [`flow_of`] know it by.
pub const FLOWS: &[(&str, Flow)] = &[
    ("enrollment", |world| Box::pin(enrollment(world))),
    ("join", |world| Box::pin(join(world))),
    ("messaging", |world| Box::pin(messaging(world))),
    ("lists without read", |world| {
        Box::pin(lists_without_read(world))
    }),
    ("claim", |world| Box::pin(claim(world))),
    ("renewal", |world| Box::pin(renewal(world))),
    ("revocation", |world| Box::pin(revocation(world))),
    ("departure", |world| Box::pin(departure(world))),
    ("watching", |world| Box::pin(watching(world))),
    ("restore", |world| Box::pin(restore(world))),
    ("signer retries", |world| Box::pin(signer_retries(world))),
    ("app retries", |world| Box::pin(app_retries(world))),
    ("append retry", |world| Box::pin(append_retry(world))),
    ("removal retries", |world| Box::pin(removal_retries(world))),
    ("claim and read retries", |world| {
        Box::pin(claim_and_read_retries(world))
    }),
    ("claim retries", |world| Box::pin(claim_retries(world))),
    ("hand-over", |world| Box::pin(hand_over(world))),
    ("hand-over aborted", |world| {
        Box::pin(hand_over_aborted(world))
    }),
    (
        "hand-over, the abort arrives after the take-over",
        |world| Box::pin(hand_over_abort_late(world)),
    ),
    (
        "hand-over, the take-over arrives after the abort",
        |world| Box::pin(hand_over_take_over_late(world)),
    ),
    ("signer, two new installs restored at once", |world| {
        Box::pin(signer_two_installs_race(world))
    }),
    ("records", |world| Box::pin(records(world))),
    ("records, superseded writes read late", |world| {
        Box::pin(superseded_writes_read_late(world))
    }),
    ("records, a deleted key forgotten", |world| {
        Box::pin(deleted_key_forgotten(world))
    }),
    ("records, permanent", |world| {
        Box::pin(permanent_records(world))
    }),
    ("invite code, spent and expired codes swept", |world| {
        Box::pin(invite_codes_swept(world))
    }),
    ("erasure", |world| Box::pin(erasure(world))),
    ("erasure, answer lost", |world| {
        Box::pin(erasure_answer_lost(world))
    }),
    ("erasure, unresolved outcome", |world| {
        Box::pin(erasure_outcome(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::Unresolved,
        ))
    }),
    ("erasure, absent unresolved outcome", |world| {
        Box::pin(erasure_outcome(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::UnresolvedAbsent,
        ))
    }),
    ("erasure, committed outcome", |world| {
        Box::pin(erasure_outcome(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::Committed,
        ))
    }),
    ("erasure, rejected outcome", |world| {
        Box::pin(erasure_outcome(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::Rejected,
        ))
    }),
    ("erasure, unavailable before authorization", |world| {
        Box::pin(erasure_unavailable_before_authorization(world))
    }),
    ("erasure, unresolved answer lost", |world| {
        Box::pin(erasure_outcome_answer_lost(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::Unresolved,
        ))
    }),
    ("erasure, committed answer lost", |world| {
        Box::pin(erasure_outcome_answer_lost(
            world,
            pubky_dispatch_client::testing::ErasureOutcome::Committed,
        ))
    }),
    ("erasure, enrolled again", |world| {
        Box::pin(erasure_enrolled_again(world))
    }),
    ("pages", |world| Box::pin(pages(world))),
    ("invite code", |world| Box::pin(invite_code(world))),
    ("deny list", |world| Box::pin(deny_list(world))),
    ("renewal, a scope dropped", |world| {
        Box::pin(renewal_drops_scope(world))
    }),
    ("renewal, a reduction unpublished", |world| {
        Box::pin(reduction_unpublished(world))
    }),
    ("renewed twice", |world| Box::pin(renewed_twice(world))),
    ("own record", |world| Box::pin(own_record(world))),
    ("third epoch", |world| Box::pin(third_epoch(world))),
    ("awaiting a key", |world| Box::pin(awaiting_key(world))),
    ("awaiting a key, the current epoch's", |world| {
        Box::pin(awaiting_current_key(world))
    }),
    ("third epoch, three readers", |world| {
        Box::pin(epochs_three_readers(world))
    }),
    (
        "rotation stopped, an app joins before it goes on",
        |world| Box::pin(joined_in_a_stopped_rotation(world)),
    ),
    ("rotation given up, its epoch completed", |world| {
        Box::pin(rotation_given_up(world))
    }),
    ("two collections", |world| Box::pin(two_collections(world))),
    ("two protocols", |world| Box::pin(two_protocols(world))),
    ("protocol deny barrier", |world| {
        Box::pin(protocol_deny_barrier(world))
    }),
    ("protocol retry after deny", |world| {
        Box::pin(protocol_retry_after_deny(world))
    }),
    ("waiting read", |world| Box::pin(waiting_read(world))),
    ("lagging app", |world| Box::pin(lagging_app(world))),
    ("behind a checkpoint", |world| {
        Box::pin(behind_a_checkpoint(world))
    }),
    ("missed item", |world| Box::pin(missed_item(world))),
    ("unreadable after a revoke", |world| {
        Box::pin(unreadable_after_revoke(world))
    }),
    ("waiting read, the account erased", |world| {
        Box::pin(waiting_read_erased(world))
    }),
    ("waiting read, the reader revoked", |world| {
        Box::pin(waiting_read_revoked(world))
    }),
    ("waiting read, a recovery in place", |world| {
        Box::pin(waiting_read_recovered(world))
    }),
    ("waiting through a handle", |world| {
        Box::pin(waiting_through_a_handle(world))
    }),
    ("connect request", |world| Box::pin(connect_request(world))),
    ("connect request, the list full", |world| {
        Box::pin(connect_request_full(world))
    }),
    ("connect request, turned off", |world| {
        Box::pin(connect_request_turned_off(world))
    }),
    ("connect request, across a provider loss", |world| {
        Box::pin(connect_request_recovered(world))
    }),
    ("connect request, a recovery in place", |world| {
        Box::pin(connect_request_recovered_in_place(world))
    }),
    ("approval, grant paths declined", |world| {
        Box::pin(grant_paths_declined(world))
    }),
    ("approval, a decline the protocol refuses", |world| {
        Box::pin(grant_paths_decline_refused(world))
    }),
    ("provider loss", |world| Box::pin(provider_loss(world))),
    ("provider loss, a sender admitted", |world| {
        Box::pin(provider_loss_sender_admitted(world))
    }),
    ("provider loss, in place", |world| {
        Box::pin(provider_loss_in_place(world))
    }),
    ("provider loss in place, a sender while staged", |world| {
        Box::pin(provider_loss_in_place_sender(world))
    }),
    ("provider loss, refused", |world| {
        Box::pin(provider_loss_refused(world))
    }),
    ("provider loss, refusals not the Dispatch's", |world| {
        Box::pin(provider_loss_refusals_in_transit(world))
    }),
    ("provider loss, restored", |world| {
        Box::pin(provider_loss_restored(world))
    }),
    ("provider loss in place, restored", |world| {
        Box::pin(provider_loss_in_place_restored(world))
    }),
    ("provider loss, refused at the same origin", |world| {
        Box::pin(provider_loss_same_origin_refused(world))
    }),
    ("provider loss, a revocation asked meanwhile", |world| {
        Box::pin(provider_loss_revocation_meanwhile(world))
    }),
    ("revocation, the time it counts from", |world| {
        Box::pin(revocation_times(world))
    }),
    ("departure, a version delivered meanwhile", |world| {
        Box::pin(departure_time(world))
    }),
    ("push registration", |world| {
        Box::pin(push_registration(world))
    }),
    ("revocation, cleanup and purge", |world| {
        Box::pin(revocation_cleanup(world))
    }),
    ("revocation, the Dispatch unread", |world| {
        Box::pin(revocation_unread(world))
    }),
    ("publication, the Homeserver's copy put right", |world| {
        Box::pin(publication_repaired(world))
    }),
    ("publication, another document at the version", |world| {
        Box::pin(publication_other_document(world))
    }),
    ("signer, a new install takes over", |world| {
        Box::pin(signer_new_install(world))
    }),
    ("signer, records behind and restored in place", |world| {
        Box::pin(signer_records_behind(world))
    }),
    (
        "signer, recovered with the key alone after a racer",
        |world| Box::pin(signer_key_recovery_after_a_racer(world)),
    ),
    (
        "signer, recovered with the key alone, the backup gone",
        |world| Box::pin(signer_key_recovery_backup_gone(world)),
    ),
    ("signer restore, a version never delivered", |world| {
        Box::pin(signer_restore_undelivered(world))
    }),
    (
        "signer restore, a revocation only the Dispatch holds",
        |world| Box::pin(signer_restore_revocation(world)),
    ),
    ("recovery upload, a claim rebuilt", |world| {
        Box::pin(recovery_upload_claim(world))
    }),
    ("recovery upload, records", |world| {
        Box::pin(recovery_upload_records(world))
    }),
    ("recovery upload, a deny list alone", |world| {
        Box::pin(recovery_upload_deny_only(world))
    }),
    ("recovery upload, refused", |world| {
        Box::pin(recovery_upload_refused(world))
    }),
    ("recovery notice, a restore behind the mark", |world| {
        Box::pin(notice_behind(world))
    }),
    ("recovery notice, the mark lost", |world| {
        Box::pin(notice_mark_lost(world))
    }),
    ("recovery notice, a fork", |world| {
        Box::pin(notice_fork(world))
    }),
    ("recovery notice, the account lost", |world| {
        Box::pin(notice_account_lost(world))
    }),
    ("recovery notice, the generation retired", |world| {
        Box::pin(notice_retired(world))
    }),
    (
        "recovery upload, the hour's slots used before the loss",
        |world| Box::pin(recovery_upload_slots_before_the_loss(world)),
    ),
    ("recovery notice, a kept batch", |world| {
        Box::pin(notice_kept_batch(world))
    }),
    (
        "recovery notice, kept batches and a provider loss",
        |world| Box::pin(notice_kept_batches_recovered(world)),
    ),
    ("revocation, a counterparty held", |world| {
        Box::pin(revocation_held(world))
    }),
    ("full limits", |world| Box::pin(full_limits(world))),
];

/// Number the alerts a flow wrote into stored signer records by hand, as the signer would:
/// each takes the next number of the records' counter.
#[cfg(test)]
pub(crate) fn number_written_alerts(held: &mut serde_json::Value) -> Result<(), String> {
    let next = held["next_alert_number"]
        .as_u64()
        .ok_or("the records have no alert counter")?;
    let count = held["alerts"]
        .as_array()
        .ok_or("the records have no alerts")?
        .len() as u64;
    let numbers: Vec<u64> = (next..next + count).collect();
    held["alert_numbers"] = serde_json::to_value(numbers).map_err(|e| e.to_string())?;
    held["next_alert_number"] = (next + count).into();
    Ok(())
}

/// An error as `Debug` shows it, without the Dispatch's `message`s: a message is for people,
/// not for programs (Dispatch wire 7.6), and the two Dispatches word theirs apart, so the
/// trace keeps none, here as in an answer's body.
pub(crate) fn shown_without_messages(error: &impl std::fmt::Debug) -> String {
    const MESSAGE: &str = "message: \"";
    let shown = format!("{error:?}");
    let mut kept = String::with_capacity(shown.len());
    let mut rest = shown.as_str();
    while let Some(at) = rest.find(MESSAGE) {
        kept.push_str(&rest[..at]);
        let text = &rest[at + MESSAGE.len()..];
        // The message ends at the first quote `Debug` didn't escape.
        let mut escaped = false;
        let end = text
            .char_indices()
            .find(|&(_, c)| {
                let ends = c == '"' && !escaped;
                escaped = c == '\\' && !escaped;
                ends
            })
            .map_or(text.len(), |(index, _)| index + 1);
        rest = text[end..].strip_prefix(", ").unwrap_or(&text[end..]);
    }
    kept.push_str(rest);
    kept
}

/// The first alphanumeric word of a `Debug` text: a status's, event's, outcome's or error's
/// variant name without any fields it carries.
pub(crate) fn debug_word(value: &impl std::fmt::Debug) -> String {
    format!("{value:?}")
        .split(|c: char| !c.is_ascii_alphanumeric())
        .next()
        .unwrap_or_default()
        .to_owned()
}

/// Up to `max` CamelCase words of `shown`, joined by spaces.
fn debug_kinds(shown: &str, max: usize) -> String {
    shown
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
        .take(max)
        .collect::<Vec<_>>()
        .join(" ")
}

/// How a call ended, for the trace: nothing of an error but up to `max` of its kinds, without
/// any Dispatch `message` text.
pub(crate) fn ended_kinds<T, E: std::fmt::Debug>(
    result: &Result<T, E>,
    max: usize,
) -> serde_json::Value {
    match result {
        Ok(_) => serde_json::json!({ "ok": true }),
        Err(error) => {
            let shown = shown_without_messages(error);
            serde_json::json!({ "ok": false, "error": debug_kinds(&shown, max) })
        }
    }
}

/// How a call ended, for the trace: nothing of an error but up to four of its kinds, without
/// any Dispatch `message` text.
pub(crate) fn ended<T, E: std::fmt::Debug>(result: &Result<T, E>) -> serde_json::Value {
    ended_kinds(result, 4)
}

/// How a party's call ended, for the trace: up to four of the error's kinds and the HTTP
/// status a Dispatch refused with, without any Dispatch `message` text.
pub(crate) fn ended_with_status<T, E: std::fmt::Debug>(result: &Result<T, E>) -> serde_json::Value {
    match result {
        Ok(_) => serde_json::json!({ "ok": true }),
        Err(error) => {
            let shown = shown_without_messages(error);
            let status = shown.split_once("status: ").and_then(|(_, rest)| {
                let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
                digits.parse::<u16>().ok()
            });
            serde_json::json!({
                "ok": false,
                "error": debug_kinds(&shown, 4),
                "status": status,
            })
        }
    }
}

/// How an app call ended, for the trace: up to `max` of the error's kinds and its code at the
/// Dispatch, without any Dispatch `message` text.
pub(crate) fn ended_app<T>(
    result: &Result<T, pubky_dispatch_client::app::AppError>,
    max: usize,
) -> serde_json::Value {
    match result {
        Ok(_) => serde_json::json!({ "ok": true }),
        Err(error) => {
            let shown = shown_without_messages(error);
            serde_json::json!({
                "ok": false,
                "error": debug_kinds(&shown, max),
                "code": error.code().map(|code| code.as_str().to_owned()),
            })
        }
    }
}

/// The occurrence of `alert` the signer holds, as a host that showed it clears it; for an
/// alert not held, a number no occurrence has, whose clear changes nothing.
pub(crate) fn occurrence(
    signer: &pubky_dispatch_signer::Signer,
    alert: &pubky_dispatch_signer::Alert,
) -> pubky_dispatch_signer::AlertOccurrence {
    signer
        .alert_occurrences()
        .into_iter()
        .find(|held| &held.alert == alert)
        .unwrap_or(pubky_dispatch_signer::AlertOccurrence {
            number: u64::MAX,
            alert: alert.clone(),
        })
}

/// The flow that sends `call` to the service; `None` for a call the service doesn't serve
/// yet, or that a later flow will send. The routes test fails when the service serves a call
/// that has no flow here, and when a flow named here doesn't send its call.
pub fn flow_of(call: &Call) -> Option<&'static str> {
    match call {
        Call::GetAccount | Call::Enroll | Call::PutIdentity | Call::GetIdentity | Call::GetApps => {
            Some("enrollment")
        }
        Call::Ops | Call::Feed | Call::GetKeys(_) | Call::GetAllow => Some("join"),
        Call::Append | Call::PutPeers | Call::Directory => Some("messaging"),
        Call::GetClaim(_) | Call::ListClaims => Some("claim"),
        Call::Revoke(_) => Some("revocation"),
        Call::Leave(_) => Some("departure"),
        Call::PutHandover | Call::GetHandover => Some("hand-over"),
        Call::GetRecord(_) | Call::ListRecords => Some("records"),
        Call::Erase => Some("erasure"),
        Call::RecoveryAdmission => Some("provider loss"),
        Call::RecoveryUpload => Some("provider loss, a sender admitted"),
        // A restored app lacks the keys of a part it passed before its loss, which went.
        Call::RequestKeys(_) => Some("restore"),
        Call::PostConnect | Call::GetConnect | Call::DeleteConnect(_) => Some("connect request"),
        // The registration only: the scripted Dispatch sends no webhooks (FAKES.md).
        Call::PutPush => Some("push registration"),
        // Not served yet.
        Call::Freeze
        | Call::Unfreeze
        | Call::Export
        | Call::ExportChunk(_)
        | Call::Import
        | Call::ImportChunk(_)
        | Call::ImportActivate => None,
    }
}
