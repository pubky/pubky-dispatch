//! Reads of the own Dispatch made at the same time (Dispatch wire 7.4.6, 7.4.9).
//!
//! Each request goes through a client of its own, so what one answer shows of the service
//! doesn't take the place of what another showed. While they are under way the app keeps only the
//! service times of the answers that came. Once all of them have ended, the answers are taken one
//! after the other, each through every check of a read made alone.

use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::task::Poll;

use futures_util::future::maybe_done;
use pubky_dispatch_core::scopes::Permission;

use super::records::RecordAsked;
use super::{App, AppError, FeedPosition, RecordRead, RecordTarget};
use crate::client::DispatchClient;
use crate::client::answers::AllowList;

/// One of the requests, with the client it goes through.
type Asked<'a> = (
    &'a DispatchClient,
    Pin<&'a mut (dyn Future<Output = ()> + Send)>,
);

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
            let highest = Arc::new(AtomicU64::new(highest));
            let mut asked = Vec::with_capacity(targets.len());
            for target in targets {
                let key = self.record_key(target)?;
                asked.push(RecordAsked {
                    key,
                    uploads: self.record_uploads(&key, &target.collection).await?,
                    client: self.client_beside(&highest)?,
                });
            }
            let lists_client = lists.then(|| self.client_beside(&highest)).transpose()?;
            // The lists first: a caller that needs a record no older than them reads it again less
            // often.
            let lists_client = lists_client.as_ref();
            let mut list = lists_client.map(|client| Box::pin(maybe_done(client.observed_allow())));
            let mut records: Vec<_> = asked
                .iter()
                .map(|one| Box::pin(maybe_done(one.client.record_with_head(&one.key))))
                .collect();
            let mut all: Vec<Asked<'_>> = Vec::with_capacity(targets.len() + 1);
            if let (Some(client), Some(read)) = (lists_client, &mut list) {
                all.push((client, read.as_mut()));
            }
            for (one, read) in asked.iter().zip(&mut records) {
                all.push((&one.client, read.as_mut()));
            }
            let ahead_of_the_store = self.guard_step();
            self.end_all(&mut all).await;
            drop(all);
            ahead_of_the_store.done();
            if let Some(alarm) = self.alarm().cloned() {
                return Err(self.raise(alarm).await);
            }
            let clients = asked.iter().map(|one| &one.client).chain(lists_client);
            DispatchClient::count_absence_once(clients);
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

    /// Make the requests of `all` until each has ended or an answer stopped the app.
    ///
    /// Each starts at its first poll, so over a network all are under way before any ends. All of
    /// them are polled at every wake, as one task: the reads give way by one waker
    /// ([`super::WaitingCalls::called`]). The service times an answer showed are kept in memory
    /// before anything else is polled, also where its request goes on with another try. So a call
    /// dropped meanwhile loses none, the next one stores them, and once one of them stopped the app
    /// no other request goes out.
    async fn end_all(&mut self, all: &mut [Asked<'_>]) {
        poll_fn(|cx| {
            let mut under_way = false;
            for (client, read) in all.iter_mut() {
                under_way |= read.as_mut().poll(cx).is_pending();
                self.note_times_beside(client);
                if self.alarm().is_some() {
                    return Poll::Ready(());
                }
            }
            match under_way {
                true => Poll::Pending,
                false => Poll::Ready(()),
            }
        })
        .await;
    }

    /// A client for one of several requests made at the same time to the own Dispatch, which share
    /// `highest`, the highest service time verified.
    fn client_beside(&self, highest: &Arc<AtomicU64>) -> Result<DispatchClient, AppError> {
        let mut client = self.own_read_client()?;
        client.keep_reads_giving_way(&self.client);
        client.compare_beside(Arc::clone(highest));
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
