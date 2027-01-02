//! Calls waiting on an app handle while a read runs.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::Poll;

use futures_util::future::poll_fn;
use futures_util::task::AtomicWaker;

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
