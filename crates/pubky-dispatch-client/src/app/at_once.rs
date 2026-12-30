//! Requests to the own Dispatch made at the same time: reads (Dispatch wire 7.4.6, 7.4.9), and
//! batches that write entries of the admission lists (Dispatch wire 6.4).
//!
//! Each request goes through a client of its own, so what one answer shows of the service
//! doesn't take the place of what another showed. While they are under way the app keeps only the
//! service times of the answers that came, and what an answer to a batch says for good
//! ([`App::judge_answer`]). Once all of them have ended, the answers are taken one after the other,
//! each through every check of a request made alone.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;

use futures_util::future::maybe_done;
use pubky_dispatch_core::scopes::Permission;

use super::batch::{New, is_refused};
use super::records::RecordAsked;
use super::{App, AppError, FeedPosition, OpBatch, RecordRead, RecordTarget};
use crate::client::answers::AllowList;
use crate::client::{Batch, CallError, DispatchClient, Submitted, Together};

/// One of the requests, with the client it goes through.
type Asked<'a, T> = (
    &'a DispatchClient,
    Pin<&'a mut (dyn Future<Output = T> + Send + 'a)>,
);

/// The refusal for good of one of several batches sent at the same time.
pub(super) struct Refused {
    /// The bytes refused.
    body: Vec<u8>,
    error: AppError,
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
            let highest = self.held_service_time().map_or(0, |held| held.highest_ms);
            let together = Arc::new(Together::new(highest));
            let mut asked = Vec::with_capacity(targets.len());
            for target in targets {
                let key = self.record_key(target)?;
                asked.push(RecordAsked {
                    key,
                    uploads: self.record_uploads(&key, &target.collection).await?,
                    client: self.client_beside(&together)?,
                });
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
                all.push((client, read.as_mut()));
            }
            for (one, read) in asked.iter().zip(&mut records) {
                all.push((&one.client, read.as_mut()));
            }
            let ahead_of_the_store = self.guard_step();
            self.end_all(&mut all, |_, _, ()| ()).await;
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
    /// before it. The call returns once every request has ended. An alarm ends them all: the
    /// batches whose answers weren't taken by then stay kept.
    ///
    /// A call dropped before it returns leaves the batches it didn't settle kept. A refusal for good
    /// that came by then ends its batch at the next try, which doesn't send it, while the app lives.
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
            Self::check_at_once(&batches)?;
            self.refuse_before_upload().await?;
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
            let mut answers = Vec::with_capacity(new.len());
            for one in &new {
                answers.push(Err(self.kept_or_dropped(one.id, error.clone()).await));
            }
            Ok(answers)
        })
        .await
    }

    /// Send the kept batches `new` at the same time, each for the first time, and settle their
    /// answers one after the other. An error says that no answer was taken.
    async fn send_at_once(
        &mut self,
        new: &[New],
    ) -> Result<Vec<Result<Submitted, AppError>>, AppError> {
        // New writes run to their end, with the requests that go before their own.
        let _to_its_end = self.client.to_its_end();
        self.check_own_key().await?;
        let unsent: Vec<_> = new.iter().map(|one| (&one.id, &one.pending)).collect();
        let stamped = self.stamp_first_sends(&unsent).await?;
        let highest = self.held_service_time().map_or(0, |held| held.highest_ms);
        let together = Arc::new(Together::new(highest));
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
        let mut all: Vec<Asked<'_, _>> = Vec::with_capacity(new.len());
        for ((client, _), call) in asked.iter().zip(&mut calls) {
            all.push((client, call.as_mut()));
        }
        // No batch of an earlier call is kept any more.
        self.refused_batches.clear();
        let mut answers: Vec<_> = new.iter().map(|_| None).collect();
        let ahead_of_the_store = self.guard_step();
        self.end_all(&mut all, |app, place, answer| {
            app.judge_answer(&new[place].signed, &asked[place].0, &answer);
            answers[place] = Some(answer);
        })
        .await;
        drop(all);
        ahead_of_the_store.done();
        if let Some(alarm) = self.alarm().cloned() {
            return Err(self.raise(alarm).await);
        }
        let mut results = Vec::with_capacity(new.len());
        for (((one, pending), (client, _)), answer) in new
            .iter()
            .zip(&stamped)
            .zip(&asked)
            .zip(answers.into_iter().flatten())
        {
            let settled = match self.next_answer_of(client).await {
                Ok(()) => {
                    let answer = self.take_submitted(&one.signed, answer).await;
                    let unsent = Some(&one.pending);
                    self.settle_answer(&one.id, unsent, pending, &one.signed, false, answer)
                        .await
                }
                // An answer before it stopped the app, or left it without its stored state.
                Err(error) => Err(self.alarm().cloned().map_or(error, AppError::Alarm)),
            };
            results.push(match settled {
                Ok(submitted) => Ok(submitted),
                Err(error) => Err(self.kept_or_dropped(one.id, error).await),
            });
        }
        Ok(results)
    }

    /// Keep what the `answer` to `batch`, which came through `client`, says for good, before anything
    /// else is done: a failing store or a dropped call can't lose it then.
    /// - One that contradicts itself or the chain stops the app (Dispatch spec 10.1).
    /// - A batch refused for good is over, but its bytes could be applied later, once another batch
    ///   of the call made room for them ([`App::refused_before`]).
    fn judge_answer(
        &mut self,
        batch: &Batch,
        client: &DispatchClient,
        answer: &Result<Submitted, CallError>,
    ) {
        let alarm = match answer {
            Ok(submitted) => {
                let at = client.last_server_time();
                self.note_head_at(submitted.head, &submitted.proofs, at)
                    .err()
            }
            Err(failure) => {
                let error = AppError::from(failure.error.clone());
                if is_refused(&error) {
                    let body = batch.body().to_vec();
                    self.refused_batches.push(Refused { body, error });
                }
                Self::contradicts_itself(&failure.error)
            }
        };
        if let Some(alarm) = alarm {
            self.hold_alarm(&alarm);
        }
    }

    /// The refusal for good of `batch` that came in an earlier call, dropped or left without its
    /// store before it settled it.
    pub(super) fn refused_before(&self, batch: &Batch) -> Option<AppError> {
        let mut refused = self.refused_batches.iter();
        let refused = refused.find(|one| one.body == batch.body());
        refused.map(|one| one.error.clone())
    }

    /// Make the requests of `all` until each has ended or an answer stopped the app. `ended` takes
    /// what each came to, with its place in `all`, before anything else is polled.
    ///
    /// Each starts at its first poll, so over a network all are under way before any ends. All of
    /// them are polled at every wake, as one task: the reads give way by one waker
    /// ([`super::WaitingCalls::called`]). The service times an answer showed are kept in memory
    /// before anything else is polled, also where its request goes on with another try. So a call
    /// dropped meanwhile loses none, the next one stores them, and once one of them stopped the app
    /// no other request goes out.
    async fn end_all<T>(
        &mut self,
        all: &mut [Asked<'_, T>],
        mut ended: impl FnMut(&mut Self, usize, T),
    ) {
        let mut under_way = vec![true; all.len()];
        poll_fn(|cx| {
            let requests = all.iter_mut().zip(&mut under_way).enumerate();
            for (place, ((client, request), under_way)) in requests.filter(|(_, one)| *one.1) {
                let answer = request.as_mut().poll(cx);
                self.note_times_beside(client);
                if let Poll::Ready(answer) = answer {
                    *under_way = false;
                    ended(self, place, answer);
                }
                if self.alarm().is_some() {
                    return Poll::Ready(());
                }
            }
            match under_way.contains(&true) {
                true => Poll::Pending,
                false => Poll::Ready(()),
            }
        })
        .await;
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
