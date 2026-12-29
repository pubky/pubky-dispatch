//! Reads of the own Dispatch made at the same time (Dispatch wire 7.4.6, 7.4.9).
//!
//! Each request goes through a client of its own, so what one answer shows of the service
//! doesn't take the place of what another showed. While they are under way the app keeps only the
//! service times of those that ended. Once all of them have, the answers are taken one after the
//! other, each through every check of a read made alone.

use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

use futures_util::FutureExt;
use futures_util::future::{OptionFuture, join, join_all};
use pubky_dispatch_core::scopes::Permission;

use super::records::RecordAsked;
use super::{App, AppError, FeedPosition, RecordRead, RecordTarget};
use crate::client::DispatchClient;
use crate::client::answers::AllowList;

impl App {
    /// Read each of `targets` ([`App::read_record_fresh_with_head`]) and, with `lists`, the
    /// signed lists ([`App::allow_list_with_head`]) at the same time: for reads of which none
    /// needs another's answer, such as the last checks before an action outside the Dispatch.
    ///
    /// Each is asked once and has its own result, the records in the order of `targets`. The call
    /// returns once every request has ended, and one that failed changes nothing in the others.
    ///
    /// A call dropped before all of them ended takes no answer. Of the requests that have ended it
    /// keeps the service times, and one that went back stops the app (Dispatch spec 10.1).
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
            // Each request starts at the first poll, so over a network all are under way before any
            // ends. The lists first: a caller that needs a record no older than them reads it again
            // less often. The times of each are kept in memory as it ends, so a call dropped with
            // others under way loses no evidence of those, and the next one stores it.
            let ahead_of_the_store = self.guard_step();
            let (list, records) = {
                let app = Mutex::new(&mut *self);
                let ended = |client: &DispatchClient| {
                    let mut app = app.lock().unwrap_or_else(PoisonError::into_inner);
                    app.note_times_beside(client);
                };
                let lists = lists_client.as_ref();
                join(
                    OptionFuture::from(
                        lists.map(|client| client.observed_allow().inspect(move |_| ended(client))),
                    ),
                    join_all(asked.iter().map(|one| {
                        let read = one.client.record_with_head(&one.key);
                        read.inspect(move |_| ended(&one.client))
                    })),
                )
                .await
            };
            ahead_of_the_store.done();
            if let Some(alarm) = self.alarm().cloned() {
                return Err(self.raise(alarm).await);
            }
            let clients = asked.iter().map(|one| &one.client).chain(&lists_client);
            DispatchClient::count_absence_once(clients);
            let mut reads = Vec::with_capacity(targets.len());
            for ((target, one), answer) in targets.iter().zip(&asked).zip(records) {
                reads.push(self.take_record_beside(target, one, answer).await);
            }
            let list = match (list, &lists_client) {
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

    /// A client for one of several requests made at the same time to the own Dispatch, which share
    /// `highest`, the highest service time verified.
    fn client_beside(&self, highest: &Arc<AtomicU64>) -> Result<DispatchClient, AppError> {
        let mut client = self.own_read_client()?;
        client.keep_reads_giving_way(&self.client);
        client.compare_beside(Arc::clone(highest));
        Ok(client)
    }

    /// Keep the service times that the call of `client`, one of several made at the same time,
    /// showed: one that went back stops the app at once (Dispatch spec 10.1).
    fn note_times_beside(&mut self, client: &DispatchClient) {
        if let Some(alarm) = self.note_service_time(Some(client)) {
            self.hold_alarm(&alarm);
        }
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
