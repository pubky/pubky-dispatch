//! Requests to the own Dispatch made at the same time: reads (Dispatch wire 7.4.6, 7.4.8, 7.4.9),
//! and batches that write entries of the admission lists (Dispatch wire 6.4).
//!
//! Each request goes through a client of its own, so what one answer shows of the service
//! doesn't take the place of what another showed. The answers are taken one after the other, each
//! through every check of a request made alone: those to batches as they come, those to reads once
//! all of them have ended. Until then the app keeps only the service times of a read's answer.

use std::future::{Future, poll_fn};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::task::Poll;

use futures_util::future::{Either, FutureExt, maybe_done, select};
use pubky_dispatch_core::http::ErrorCode;
use pubky_dispatch_core::scopes::Permission;

use super::batch::{New, check_at_once, kept_or_dropped, refuse_before_upload};
use super::records::{LIST_PAGE, RecordAsked};
use super::{
    App, AppError, ClaimLookup, ClaimRead, FeedPosition, IdentityRefresh, OpBatch, RecordRead,
    RecordTarget, Refusal,
};
use crate::client::answers::{AllowList, RecordPage};
use crate::client::{DispatchClient, Submitted, Together};
use crate::error::{ClientError, TransportError};

/// One of the requests under way: its place among them, the client it goes through, and itself.
type Asked<'a, T> = (
    usize,
    &'a DispatchClient,
    Pin<&'a mut (dyn Future<Output = T> + Send + 'a)>,
);

/// A page of one collection's records, asked for beside those of others
/// ([`App::ask_pages_at_once`]).
pub(super) struct PageAsked {
    /// The client it was asked with, whose evidence counts once the page is taken.
    pub(super) client: DispatchClient,
    pub(super) answer: Result<RecordPage, ClientError>,
}

impl PageAsked {
    /// Whether the service refused the page for now, as it may one too many of an app's list
    /// reads at the same time (Dispatch wire 7.4.9). Nothing of such an answer is used.
    pub(super) fn was_one_too_many(&self) -> bool {
        matches!(
            self.answer,
            Err(ClientError::Dispatch {
                code: ErrorCode::Unavailable,
                ..
            })
        )
    }
}

impl App {
    /// Read each of `targets` ([`App::read_record_fresh_with_head`]) and, with `lists`, the
    /// signed lists ([`App::allow_list_with_head`]) at the same time: for reads of which none
    /// needs another's answer, such as the last checks before an action outside the Dispatch.
    ///
    /// Each is asked once and has its own result, the records in the order of `targets`. The call
    /// returns once every request has ended, and one that failed changes nothing in the others.
    ///
    /// A service time that went back stops the app (Dispatch spec 10.1): it ends the requests under
    /// way, and no further one is made. A call dropped before all of them ended takes no answer. It
    /// keeps the service time of every answer that came, one that only led to another try too.
    ///
    /// The Dispatch may have answered them in any order. A caller that needs one to be no older
    /// than another compares their positions ([`App::received_order`]) and reads again.
    ///
    /// # Errors
    ///
    /// What refuses both calls before they ask, such as a stopped app, and
    /// [`super::Refusal::Usage`] for lists without `lists.read`: nothing is asked then. An alarm in
    /// any one answer, whatever became of the others.
    #[allow(clippy::type_complexity)]
    pub async fn read_at_once(
        &mut self,
        targets: &[RecordTarget],
        lists: bool,
    ) -> Result<
        (
            Vec<Result<(RecordRead, Option<FeedPosition>), AppError>>,
            Option<Result<(AllowList, Option<FeedPosition>), AppError>>,
        ),
        AppError,
    > {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            if lists {
                self.need(Permission::ListsRead).await?;
            }
            let together = self.together();
            let mut asked = Vec::with_capacity(targets.len());
            for target in targets {
                asked.push(self.record_beside(target, &together).await?);
            }
            let lists_client = lists.then(|| self.client_beside(&together)).transpose()?;
            // The lists first: a caller that needs a record no older than them reads it again less
            // often.
            let lists_client = lists_client.as_ref();
            let mut list = lists_client.map(|client| Box::pin(maybe_done(client.observed_allow())));
            let mut records: Vec<_> = asked
                .iter()
                .map(|one| Box::pin(maybe_done(one.client.record_with_head(&one.key))))
                .collect();
            let mut all: Vec<Asked<'_, ()>> = Vec::with_capacity(targets.len() + 1);
            if let (Some(client), Some(read)) = (lists_client, &mut list) {
                all.push((targets.len(), client, read.as_mut()));
            }
            for (place, (one, read)) in asked.iter().zip(&mut records).enumerate() {
                all.push((place, &one.client, read.as_mut()));
            }
            let ahead_of_the_store = self.guard_step();
            while self.next_ended(&mut all).await.is_some() {}
            drop(all);
            ahead_of_the_store.done();
            if let Some(alarm) = self.alarm().cloned() {
                return Err(self.raise(alarm).await);
            }
            let records: Vec<_> = records
                .iter_mut()
                .filter_map(|read| read.as_mut().take_output())
                .collect();
            let mut reads = Vec::with_capacity(targets.len());
            for ((target, one), answer) in targets.iter().zip(&asked).zip(records) {
                reads.push(self.take_record_beside(target, one, answer).await);
            }
            let list = list.and_then(|mut read| read.as_mut().take_output());
            let list = match (list, lists_client) {
                (Some(answer), Some(client)) => Some(match self.next_answer_of(client).await {
                    Ok(()) => self.take_allow_list(answer).await,
                    Err(error) => Err(error),
                }),
                _ => None,
            };
            // The answers after it were refused, those before it count no more.
            if let Some(alarm) = self.alarm() {
                return Err(AppError::Alarm(alarm.clone()));
            }
            Ok((reads, list))
        })
        .await
    }

    /// Read a record ([`App::read_record_fresh`]), and a claim with the own `identity.json` from
    /// the Homeserver ([`App::read_claim_and_identity`]), at the same time: for an attempt that a
    /// record is judged before, where neither needs the other's answer.
    ///
    /// Each is asked once. The record's answer is taken first, then the claim's, then the
    /// identity's, whichever comes first, so the caller judges the record before the claim, and the
    /// claim before what the Homeserver answered. The first result is the record's. The second is
    /// what [`App::read_claim_and_identity`] would return, so a claim that can't be read has the
    /// call wait for no answer of the Homeserver, while a record that can't be read says nothing of
    /// the claim.
    ///
    /// `goes_on` says of the record's result whether the attempt goes on after it. Where it doesn't,
    /// as for a record that shows the attempt's work done, the call waits for no answer of the
    /// Homeserver either, which may be silent for as long as the host lets it: the identity's result
    /// is `None` unless its answer was there by then, and an attempt made all the same reads the
    /// identity again. It is asked only before such a wait, so at most once: not where the
    /// Homeserver's answer is there already, nor beside a claim that can't be read.
    ///
    /// A Dispatch that answers that it doesn't host the account has the app read its own
    /// `identity.json` once more, as after a record read alone (Dispatch spec 12.6), also where the
    /// answer to the read made beside is there already.
    ///
    /// An alarm stops the app and is the result of the read that showed it. A service time that went
    /// back (Dispatch spec 10.1) ends both requests to the Dispatch and is the record's result,
    /// whichever answer showed it. The answers after an alarm aren't taken, but for one of the
    /// Homeserver, as beside a claim that can't be read. A call dropped before the Dispatch answered
    /// both takes no answer, as [`App::read_at_once`].
    ///
    /// # Errors
    ///
    /// What refuses a read before it asks, such as a stopped app: nothing is asked then.
    #[allow(clippy::type_complexity)]
    pub async fn read_record_claim_and_identity(
        &mut self,
        target: &RecordTarget,
        claim_key: &[u8; 32],
        goes_on: impl FnOnce(&Result<RecordRead, AppError>) -> bool + Send,
    ) -> Result<
        (
            Result<RecordRead, AppError>,
            Result<(Option<ClaimRead>, Option<Result<IdentityRefresh, AppError>>), AppError>,
        ),
        AppError,
    > {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            let together = self.together();
            let asked = self.record_beside(target, &together).await?;
            let claim_client = self.client_beside(&together)?;
            let mut record = Box::pin(maybe_done(asked.client.record_with_head(&asked.key)));
            let mut claim = Box::pin(maybe_done(claim_client.claim(claim_key)));
            let (record, claim, answer) = {
                let identity = pin!(self.ask_own_identity());
                // The Homeserver's request goes on while the answers are taken: that can read the
                // same file once more, and a host may read one at a time for an identity.
                let own = pin!(async {
                    let mut all: Vec<Asked<'_, ()>> = vec![
                        (0, &asked.client, record.as_mut()),
                        (1, &claim_client, claim.as_mut()),
                    ];
                    let ahead_of_the_store = self.guard_step();
                    while self.next_ended(&mut all).await.is_some() {}
                    drop(all);
                    ahead_of_the_store.done();
                    let record = match (self.alarm().cloned(), record.as_mut().take_output()) {
                        (None, Some(answer)) => self
                            .take_record_beside(target, &asked, answer)
                            .await
                            .map(|(read, _)| read),
                        (None, None) => Err(Refusal::Stopped.into()),
                        (Some(alarm), _) => Err(self.raise(alarm).await),
                    };
                    // Before the app's client takes the answer over, which leaves this time behind.
                    let claim_time = claim_client.latest_compared_time();
                    let claim = match (
                        self.next_answer_of(&claim_client).await,
                        claim.as_mut().take_output(),
                    ) {
                        (Ok(()), Some(answer)) => self
                            .take_claim_answer(claim_key, answer, claim_time)
                            .await
                            .map(ClaimLookup::into_read),
                        (Ok(()), None) => Err(Refusal::Stopped.into()),
                        (Err(error), _) => Err(error),
                    };
                    (record, claim)
                });
                match select(own, identity).await {
                    Either::Left(((record, claim), mut identity)) => {
                        match (&mut identity).now_or_never() {
                            Some(answer) => (record, claim, answer),
                            None if claim.is_ok() && goes_on(&record) => {
                                (record, claim, identity.await)
                            }
                            None => return Ok((record, claim.map(|claim| (claim, None)))),
                        }
                    }
                    Either::Right((answer, own)) => {
                        let (record, claim) = own.await;
                        (record, claim, answer)
                    }
                }
            };
            let claim = self.take_identity_beside(claim, answer).await;
            Ok((
                record,
                claim.map(|(claim, identity)| (claim, Some(identity))),
            ))
        })
        .await
    }

    /// Submit several batches that only put and delete entries of the admission lists
    /// ([`pubky_dispatch_core::ops::OpKind::AllowPut`],
    /// [`pubky_dispatch_core::ops::OpKind::AllowDelete`]), at the same time, for a change of more
    /// entries than one batch holds. Each batch applies whole or not at all, and one that is
    /// refused changes nothing in the others.
    ///
    /// Batches kept from earlier calls go first, as before [`App::submit_batch`], and none of these
    /// is sent while one is left. All of them are saved before the first is sent, in the order
    /// given. The Dispatch may apply them in any order, and one kept without an answer goes again
    /// after others of the call were applied, so an entry is written once in the call.
    ///
    /// Returns each batch's own result, in the order given: what [`App::submit_batch`] would answer
    /// for it. One without an answer is [`AppError::Kept`] and goes again by itself, after those
    /// before it. The call returns once every request has ended. An alarm ends them all, and so
    /// does a store that fails to settle an answer: the batches whose answers weren't taken by then
    /// stay kept.
    ///
    /// Each answer is settled, in a commit of its own, as it comes. So a call dropped before it
    /// returns leaves kept only the batches that had no answer yet.
    ///
    /// [`OpBatch::may_wait`] counts where each batch has it.
    ///
    /// # Errors
    ///
    /// With nothing of the call saved or sent: [`super::Refusal::Usage`] for an empty batch, one of
    /// more than 8 entries, an entry written twice, or a batch that holds anything else, such as a
    /// condition, a local write, a protocol or a deadline; and what refuses any write before it is
    /// saved, such as [`AppError::Ahead`] or a stopped app.
    pub async fn submit_at_once(
        &mut self,
        batches: Vec<OpBatch>,
    ) -> Result<Vec<Result<Submitted, AppError>>, AppError> {
        Box::pin(async move {
            self.ready_local().await?;
            self.refuse_when_stopped()?;
            self.may_write_own()?;
            check_at_once(&batches)?;
            refuse_before_upload(&self.reader(), None).await?;
            if batches.is_empty() {
                return Ok(Vec::new());
            }
            let waits = batches.iter().all(OpBatch::waits);
            let behind = self.kept_go_first(waits).await?;
            // The answer to one of those may have changed what the app may write.
            self.may_write_own()?;
            let (new, tx) = self.stage_new(batches).await?;
            // From this commit on, a failure says of each batch whether it is kept: a commit
            // answered `StoreError::Unknown` may have kept them too.
            let sent = match (self.commit(tx).await, behind) {
                (Ok(()), None) => self.send_at_once(&new).await,
                (Ok(()), Some(error)) | (Err(error), _) => Err(error),
            };
            let error = match sent {
                Ok(answers) => return Ok(answers),
                Err(error) => error,
            };
            let reader = self.reader();
            let mut answers = Vec::with_capacity(new.len());
            for one in &new {
                answers.push(Err(kept_or_dropped(&reader, one.id, error.clone()).await));
            }
            Ok(answers)
        })
        .await
    }

    /// Send the kept batches `new` at the same time, each for the first time, and settle each answer
    /// as it comes, before the next is looked at. An error says that none was sent, also where they
    /// are marked as sent by then: those are kept as batches that may have been.
    async fn send_at_once(
        &mut self,
        new: &[New],
    ) -> Result<Vec<Result<Submitted, AppError>>, AppError> {
        // New writes run to their end, with the requests that go before their own.
        let _to_its_end = self.client.to_its_end();
        self.check_own_key().await?;
        let unsent: Vec<_> = new.iter().map(|one| (&one.id, &one.pending)).collect();
        let stamped = self.stamp_first_sends(&unsent).await?;
        let together = self.together();
        let mut asked = Vec::with_capacity(new.len());
        for one in new {
            let key = self.before_submit(&one.signed).await?;
            asked.push((self.client_beside(&together)?, key));
        }
        let mut calls: Vec<_> = new
            .iter()
            .zip(&asked)
            .map(|(one, (client, key))| Box::pin(client.submit_before(&one.signed, key, None)))
            .collect();
        let mut under_way: Vec<Asked<'_, _>> = Vec::with_capacity(new.len());
        for (place, ((client, _), call)) in asked.iter().zip(&mut calls).enumerate() {
            under_way.push((place, client, call.as_mut()));
        }
        // For a batch whose answer isn't taken, until it is known why.
        let not_taken = |_| Err(AppError::Refused(Refusal::Stopped));
        let mut results: Vec<_> = new.iter().map(not_taken).collect();
        let mut failed = None;
        while let Some((place, answer)) = self.next_ended(&mut under_way).await {
            let (one, (client, _)) = (&new[place], &asked[place]);
            let settled = match self.next_answer_of(client).await {
                Ok(()) => {
                    let answer = self.take_submitted(&one.signed, answer).await;
                    let (unsent, pending) = (Some(&one.pending), &stamped[place]);
                    self.settle_answer(&one.id, unsent, pending, &one.signed, false, answer)
                        .await
                }
                Err(error) => Err(error),
            };
            // The store failed, in a read or in the commit: after a failed commit what this answer
            // told of the chain is lost with the state that is loaded again, and the next answer
            // couldn't be held against it. So the call ends as if it was dropped here, and the
            // batches left go again in their order, one by one.
            failed = settled
                .as_ref()
                .err()
                .filter(|error| matches!(error, AppError::Store(_)) || self.needs_reload())
                .cloned();
            results[place] = settled;
            if failed.is_some() {
                break;
            }
        }
        let ended_by = match self.alarm().cloned() {
            Some(alarm) => Some(self.raise(alarm).await),
            None => failed,
        };
        if let Some(why) = ended_by {
            for result in &mut results {
                if matches!(result, Err(AppError::Refused(Refusal::Stopped))) {
                    *result = Err(why.clone());
                }
            }
        }
        let reader = self.reader();
        for (one, result) in new.iter().zip(&mut results) {
            if let Err(error) = result {
                *error = kept_or_dropped(&reader, one.id, error.clone()).await;
            }
        }
        Ok(results)
    }

    /// Wait for the next of the requests `under_way` to end, and take it out: its place, and what it
    /// came to. `None` once none is left or an answer stopped the app, which ends the others.
    ///
    /// Each starts at its first poll, so over a network all are under way before any ends. All of
    /// them are polled at every wake, as one task: the reads give way by one waker
    /// ([`super::WaitingCalls::called`]). The service times an answer showed are kept in memory
    /// before anything else is polled, also where its request goes on with another try. So a call
    /// dropped meanwhile loses none, the next one stores them, and once one of them stopped the app
    /// no other request goes out.
    async fn next_ended<T>(&mut self, under_way: &mut Vec<Asked<'_, T>>) -> Option<(usize, T)> {
        poll_fn(|cx| {
            let mut at = 0;
            while self.alarm().is_none() {
                let Some((place, client, request)) = under_way.get_mut(at) else {
                    return match under_way.is_empty() {
                        true => Poll::Ready(None),
                        false => Poll::Pending,
                    };
                };
                let answer = request.as_mut().poll(cx).map(|answer| (*place, answer));
                self.note_times_beside(client);
                if answer.is_ready() {
                    under_way.remove(at);
                    return answer.map(Some);
                }
                at += 1;
            }
            Poll::Ready(None)
        })
        .await
    }

    /// Ask for the next page of each of several collections' records at the same time, each given
    /// by its ID and the key to go on after (Dispatch wire 7.4.9). Returns the answers in the order
    /// asked, once every request has ended: the caller judges each in its turn
    /// ([`App::next_answer_of`]), or leaves it, which takes nothing of it but its service time and
    /// its head. The heads are held against the chain here, so that one that contradicts it or
    /// another of them isn't lost with a page that is left (Dispatch wire 6.7).
    ///
    /// # Errors
    ///
    /// The alarm of a service time that went back, which ends the others, or of a head that
    /// contradicts the chain (Dispatch spec 10.1).
    pub(super) async fn ask_pages_at_once(
        &mut self,
        collections: &[([u8; 32], Option<[u8; 32]>)],
    ) -> Result<Vec<PageAsked>, AppError> {
        let together = self.together();
        let mut clients = Vec::with_capacity(collections.len());
        for _ in collections {
            clients.push(self.client_beside(&together)?);
        }
        let mut pages: Vec<_> = collections
            .iter()
            .zip(&clients)
            .map(|((id, after), client)| {
                Box::pin(maybe_done(client.records(
                    id,
                    after.as_ref(),
                    Some(LIST_PAGE),
                )))
            })
            .collect();
        let mut all: Vec<Asked<'_, ()>> = Vec::with_capacity(pages.len());
        for (place, (client, page)) in clients.iter().zip(&mut pages).enumerate() {
            all.push((place, client, page.as_mut()));
        }
        let ahead_of_the_store = self.guard_step();
        let began = self.now();
        while self.next_ended(&mut all).await.is_some() {}
        drop(all);
        ahead_of_the_store.done();
        if let Some(alarm) = self.alarm().cloned() {
            return Err(self.raise(alarm).await);
        }
        let took_too_long = self.now().saturating_sub(began) >= self.config.call_budget_ms;
        let answers: Vec<_> = pages
            .iter_mut()
            .filter_map(|page| page.as_mut().take_output())
            .collect();
        drop(pages);
        let asked: Vec<_> = clients
            .into_iter()
            .zip(answers)
            .map(|(client, answer)| PageAsked { client, answer })
            .collect();
        // In the order of the chain: an answer that still showed an earlier head bounds when the
        // items after it were written.
        let mut heads: Vec<_> = asked
            .iter()
            .filter_map(|asked| {
                let page = asked.answer.as_ref().ok()?;
                Some((page.head, asked.client.last_server_time()))
            })
            .collect();
        heads.sort_by_key(|(head, answered)| (head.seq, *answered));
        for (head, answered) in heads {
            self.check_head(head, answered).await?;
        }
        self.lists_one_by_one |= took_too_long
            || asked.iter().any(|page| {
                page.was_one_too_many()
                    || matches!(
                        page.answer,
                        Err(ClientError::Transport(TransportError::Timeout))
                    )
            });
        Ok(asked)
    }

    /// What requests made at the same time to the own Dispatch share.
    fn together(&self) -> Arc<Together> {
        let highest = self.held_service_time().map_or(0, |held| held.highest_ms);
        Arc::new(Together::new(highest))
    }

    /// What the read of `target` is asked with beside others, which share `together`.
    async fn record_beside(
        &self,
        target: &RecordTarget,
        together: &Arc<Together>,
    ) -> Result<RecordAsked, AppError> {
        let key = self.record_key(target)?;
        Ok(RecordAsked {
            key,
            uploads: self
                .records()
                .record_uploads(&key, &target.collection)
                .await?,
            client: self.client_beside(together)?,
        })
    }

    /// A client for one of several requests made at the same time to the own Dispatch, which share
    /// `together`.
    fn client_beside(&self, together: &Arc<Together>) -> Result<DispatchClient, AppError> {
        let mut client = self.own_read_client()?;
        client.keep_reads_giving_way(&self.client);
        client.call_together(Arc::clone(together));
        Ok(client)
    }

    /// Keep the service times that the call of `client`, one of several made at the same time,
    /// showed since they were last kept: one that went back stops the app at once (Dispatch spec
    /// 10.1).
    fn note_times_beside(&mut self, client: &DispatchClient) {
        if let Some(alarm) = self.note_service_time(Some(client)) {
            self.hold_alarm(&alarm);
        }
        client.compared_times_kept();
    }

    /// Have the answer `client` got judged next, on the state the answers taken before it left:
    /// reloaded where a commit failed, and refused in an app that one of them stopped.
    pub(super) async fn next_answer_of(&mut self, client: &DispatchClient) -> Result<(), AppError> {
        self.reload_if_needed().await?;
        self.refuse_when_stopped()?;
        self.client.take_answer_of(client);
        Ok(())
    }
}
