//! Calls that wait for the app while a read has it.
//!
//! An app serves one call at a time, and a read after a time away has many messages to
//! handle, each with a request of its own. A host whose other calls shouldn't wait for all of
//! them counts each one that waits in a [`WaitingCalls`] and reads with
//! [`App::receive_until_called`], which ends after the item in hand while one waits.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use futures_util::future::poll_fn;
use futures_util::task::AtomicWaker;

use super::{App, AppError, ReceiveReport};

/// How many calls wait for one app: a handle the host keeps beside the app and clones to
/// wherever its calls come from.
///
/// A call that waits holds a [`WaitingCall`] until it has the app, or gives up. So nobody sets
/// or clears anything: a call that comes just before a read begins ends that read as one that
/// comes in its middle does, and a call behind another still counts once the first has gone.
///
/// ```
/// # use pubky_dispatch_client::app::WaitingCalls;
/// # async fn call(calls: WaitingCalls, app: futures_util::lock::Mutex<()>) {
/// let waiting = calls.add();
/// let app = app.lock().await;
/// drop(waiting);
/// // ... the call itself
/// # drop(app);
/// # }
/// ```
///
/// A host with a queue puts the [`WaitingCall`] into the queue with the call, and drops it as
/// it takes the call out. The read itself isn't counted: it would end itself after one item.
#[derive(Clone, Debug, Default)]
pub struct WaitingCalls(Arc<Waiting>);

#[derive(Debug, Default)]
struct Waiting {
    calls: AtomicUsize,
    /// Whoever has the app, while it waits for a call to come ([`WaitingCalls::called`]).
    waker: AtomicWaker,
}

impl WaitingCalls {
    /// Count a call that waits from now on, until what this returns is dropped.
    pub fn add(&self) -> WaitingCall {
        self.0.calls.fetch_add(1, Ordering::Release);
        self.0.waker.wake();
        WaitingCall(Arc::clone(&self.0))
    }

    /// Whether a call waits now. A host that does work of its own after a read, one unit after
    /// another, asks between two of them, as the read does between two items.
    #[must_use]
    pub fn any(&self) -> bool {
        self.0.calls.load(Ordering::Acquire) > 0
    }

    /// Ends once a call waits. Only one task waits here at a time, that of the app's one call: it
    /// polls the requests it makes at the same time with one waker.
    pub(crate) async fn called(&self) {
        poll_fn(|cx| {
            // Registered first, so a call added after the look wakes this.
            self.0.waker.register(cx.waker());
            if self.any() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        })
        .await;
    }
}

/// One call that waits for the app ([`WaitingCalls::add`]), for as long as this isn't dropped.
#[must_use = "the call counts as waiting only while this is held"]
#[derive(Debug)]
pub struct WaitingCall(Arc<Waiting>);

impl Drop for WaitingCall {
    fn drop(&mut self) {
        self.0.calls.fetch_sub(1, Ordering::Release);
    }
}

/// While this is held, the app's reads give way ([`App::reads_give_way_to`]).
#[must_use = "the reads give way only while this is held"]
#[derive(Debug)]
pub struct ReadsGiveWay {
    /// The client has them only for as long as this holds them.
    _calls: Arc<WaitingCalls>,
}

impl App {
    /// Have the app's reads give way to a call that waits in `calls`, from now on until what
    /// this returns is dropped. It is for a call that reads for long before it writes: while the
    /// Dispatch doesn't answer, the host can end it by counting in `calls`. The call then fails
    /// with [`TransportError::GaveWay`], as for a read that got no answer, and has written
    /// nothing of its own, if the protocol drops the value right before the call saves or
    /// submits anything. From then on the call runs to its end.
    ///
    /// While a call waits:
    ///
    /// - a `GET` to the own Dispatch ends, and no further one is begun;
    /// - a batch kept from an earlier call isn't sent again, and one just being sent ends too: a
    ///   read sends those before the feed. It stays kept in its place and goes again, the same
    ///   bytes, as after a request that got no answer.
    ///
    /// Every other request runs to its end: one with a new batch, those the batch needs right
    /// before it, one with another write, one to the Homeserver, and one to another identity's
    /// Dispatch. So does a kept batch once its sending has begun, the reading of the time for it
    /// included, if it has a deadline for its first send ([`super::OpBatch::first_send_before`]) or
    /// an own `attempt`. The wait for the feed ([`super::FeedWait`]) doesn't hold the app, and
    /// gives way to nobody. An ended request tells nothing of the service, so it counts as no
    /// outage and as no answer: neither is a copy the app keeps given for it. A second call of this
    /// takes the place of the first.
    ///
    /// [`TransportError::GaveWay`]: crate::error::TransportError::GaveWay
    pub fn reads_give_way_to(&self, calls: &WaitingCalls) -> ReadsGiveWay {
        let calls = Arc::new(calls.clone());
        self.client.reads_give_way_to(Arc::downgrade(&calls));
        ReadsGiveWay { _calls: calls }
    }

    /// [`App::receive`] with no wait, which ends early while a call waits in `calls`: that call
    /// waits for the item in hand and what the read does at its end, not for everything that
    /// came while the app was away.
    ///
    /// It ends where a read whose time budget is spent does, and only there, so nothing is
    /// lost, reordered or handled twice. Each of its looping steps still does its first unit
    /// ([`App::receive`], "Worst case"): however many calls keep coming, every read handles
    /// one more item of the feed, or one more page of a listing that has to come before it. A
    /// read that left something for this reason says [`ReceiveReport::more`], and the next one
    /// goes on from there, after a restart too. The host runs every call that waits, then
    /// reads on at once.
    ///
    /// Only this read looks at `calls`. Any other call goes to its end whoever waits, a read
    /// it makes with [`App::receive`] included.
    ///
    /// # Errors
    ///
    /// As [`App::receive`].
    pub async fn receive_until_called(
        &mut self,
        calls: &WaitingCalls,
    ) -> Result<ReceiveReport, AppError> {
        let mut report = self.read_feed(None, Some(calls)).await?;
        report.more |= report.page_kept;
        Ok(report)
    }
}
