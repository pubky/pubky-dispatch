//! Signer-side delivery. The caller owns consent, persistence and the grant.

use std::collections::VecDeque;
use std::future::poll_fn;
use std::time::{Duration, Instant, SystemTime};

use futures_util::{StreamExt, TryStreamExt, stream};
use url::Url;

use super::{
    Error, Inbox, InboxHttp, Index, MAX_BYTES, PARALLEL, PART, check_claim, delete_budget, http,
    relay,
};

const WINDOW: Duration = Duration::from_secs(60);

/// Check the encrypted length, including the nonce and tag, against the
/// configured relay quota (`slots`). A retry refreshes the same channels.
/// This check neither measures current occupancy nor reserves space.
///
/// # Errors
///
/// Rejects an oversized claim or insufficient room for all messages and the grant.
pub fn check_capacity(size: usize, slots: usize) -> Result<(), Error> {
    if size > MAX_BYTES {
        return Err(Error::InvalidClaim);
    }
    let pieces = if size <= PART { 0 } else { size.div_ceil(PART) };
    if pieces + 2 > slots {
        return Err(Error::Capacity);
    }
    Ok(())
}

/// One time budget from the start of upload through grant issuance.
/// Both clocks are checked because a device may sleep during sign-in.
pub struct DeliveryWindow {
    start: Instant,
    wall: SystemTime,
}

impl DeliveryWindow {
    fn start() -> Self {
        Self {
            start: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Limit this attempt to the smaller of the remaining consent and upload times.
    ///
    /// # Errors
    ///
    /// Returns a timeout after either expires or the wall clock moves backwards.
    pub fn remaining(&self, consent_left: Duration) -> Result<Duration, Error> {
        let wall = self.wall.elapsed().map_err(|_| Error::Timeout)?;
        WINDOW
            .checked_sub(self.start.elapsed().max(wall))
            .map(|remaining| remaining.min(consent_left))
            .filter(|remaining| !remaining.is_zero())
            .ok_or(Error::Timeout)
    }

    /// Check that there are at least five seconds to start a one-shot grant.
    ///
    /// # Errors
    ///
    /// Fails if too little consent or delivery time remains.
    pub fn check_grant(&self, consent_left: Duration) -> Result<(), Error> {
        if self.remaining(consent_left)? < Duration::from_secs(5) {
            return Err(Error::Timeout);
        }
        Ok(())
    }

    /// Bound a single operation, checking both clocks again after suspension.
    /// Before granting, check release and persist the attempt. Call
    /// [`Self::check_grant`] again immediately before polling the grant. A timeout
    /// during the grant is an uncertain outcome and must never trigger a retry.
    ///
    /// # Errors
    ///
    /// Returns a timeout when the attempt runs out of time.
    pub async fn run<T>(
        &self,
        consent_left: impl Fn() -> Duration,
        work: impl Future<Output = T>,
    ) -> Result<T, Error> {
        let mut work = std::pin::pin!(work);
        let guarded = poll_fn(|cx| {
            self.remaining(consent_left())?;
            work.as_mut().poll(cx).map(Ok)
        });
        tokio::time::timeout(self.remaining(consent_left())?, guarded)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

impl Inbox {
    /// Box the signed claim once. Save the result before the first POST.
    ///
    /// # Errors
    ///
    /// Rejects invalid claim framing or a failure to seal the box.
    pub fn seal(&self, claim: &[u8]) -> Result<Vec<u8>, Error> {
        check_claim(claim)?;
        self.encrypt(claim)
    }

    /// Open a saved box for comparison with the signer's current release.
    /// The caller must also compare the request and approved capabilities.
    ///
    /// # Errors
    ///
    /// Rejects an invalid box or a message other than a signed claim.
    pub fn open_saved(&self, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let claim = self.decrypt(sealed)?;
        check_claim(&claim)?;
        Ok(claim)
    }

    /// Post the saved box, refreshing all pieces before publishing their index.
    /// This does not issue a grant. On retry the host must first confirm the
    /// signer still releases the same claim and capabilities for this request.
    ///
    /// # Errors
    ///
    /// Rejects invalid boxes or insufficient slots. Stops at the first relay
    /// failure or expiry. Observe [`Error::backoff`] before another attempt.
    pub async fn post_sealed(
        &self,
        client: &impl InboxHttp,
        sealed: &[u8],
        slots: usize,
        consent_left: impl Fn() -> Duration,
    ) -> Result<DeliveryWindow, Error> {
        check_capacity(sealed.len(), slots)?;
        self.open_saved(sealed)?;
        let window = DeliveryWindow::start();
        window
            .run(
                &consent_left,
                self.upload(sealed, |url, body| http::post(client, url, body)),
            )
            .await??;
        window.remaining(consent_left())?;
        Ok(window)
    }

    pub(super) async fn upload<F>(
        &self,
        sealed: &[u8],
        post: impl Fn(Url, Vec<u8>) -> F,
    ) -> Result<(), Error>
    where
        F: Future<Output = Result<(), Error>>,
    {
        let root = self.channel()?;
        if sealed.len() <= PART {
            return post(root, sealed.to_vec()).await;
        }
        let post = &post;
        let index = Index::new(sealed)?;
        for (batch, group) in sealed.chunks(PARALLEL * PART).enumerate() {
            let index = &index;
            futures_util::future::try_join_all(group.chunks(PART).enumerate().map(
                |(i, bytes)| async move {
                    post(index.piece(self, batch * PARALLEL + i)?, bytes.to_vec()).await
                },
            ))
            .await?;
        }
        post(root, self.encrypt(&index.encode())?).await
    }
}

/// A cleanup queue for one relay. Keep separate queues so throttling one
/// relay cannot delay another. Only queue a box if no grant was attempted
/// and no further attempt will use those channels.
#[derive(Default)]
pub struct Abandoned {
    uploads: VecDeque<std::vec::IntoIter<Url>>,
}

impl Abandoned {
    /// Add the piece channels specific to this saved box.
    ///
    /// # Errors
    ///
    /// Fails for an invalid saved box or inbox URL.
    pub fn add(&mut self, inbox: &Inbox, sealed: &[u8]) -> Result<(), Error> {
        inbox.open_saved(sealed)?;
        if sealed.len() > PART {
            let index = Index::new(sealed)?;
            let urls = (0..index.count())
                .map(|i| index.piece(inbox, i))
                .collect::<Result<Vec<_>, _>>()?;
            self.uploads.push_back(urls.into_iter());
        }
        Ok(())
    }

    /// Also remove the single message or index when the host knows that
    /// no other delivery can use this sign-in. Never queue a shared root.
    ///
    /// # Errors
    ///
    /// Fails if the original channel cannot be constructed.
    pub fn add_exclusive_root(&mut self, inbox: &Inbox) -> Result<(), Error> {
        self.uploads.push_back(vec![inbox.channel()?].into_iter());
        Ok(())
    }

    fn channels(mut self) -> impl Iterator<Item = Url> {
        // Round robin across uploads. Only their first batch may have reached the relay.
        std::iter::from_fn(move || {
            let mut upload = self.uploads.pop_front()?;
            let url = upload.next()?;
            if upload.len() > 0 {
                self.uploads.push_back(upload);
            }
            Some(url)
        })
    }

    /// Make one bounded cleanup pass outside the signer's critical section.
    /// Do not delay a live approval to wait for this. Unremoved pieces expire.
    ///
    /// # Errors
    ///
    /// Stops on throttling or timeout. Other failures are best effort.
    pub async fn discard(self, client: &impl InboxHttp) -> Result<(), Error> {
        let count = self
            .uploads
            .iter()
            .map(ExactSizeIterator::len)
            .sum::<usize>();
        let deletes = stream::iter(self.channels())
            .map(Ok)
            .try_for_each_concurrent(PARALLEL, |url| async move {
                match relay::delete(client, url).await {
                    Err(e) if e == Error::Timeout || e.backoff().is_some() => Err(e),
                    _ => Ok(()),
                }
            });
        tokio::time::timeout(delete_budget(count.min(100)), deletes)
            .await
            .map_err(|_| Error::Timeout)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_approval_window_observes_consent_and_sleep() {
        let window = DeliveryWindow::start();
        assert_eq!(window.check_grant(Duration::from_secs(5)), Ok(()));
        assert_eq!(
            window.check_grant(Duration::from_secs(4)),
            Err(Error::Timeout)
        );
        let suspended = DeliveryWindow {
            wall: SystemTime::now() - WINDOW,
            ..window
        };
        let mut started = false;
        let result = suspended
            .run(|| WINDOW, async {
                started = true;
            })
            .await;
        assert_eq!(result, Err(Error::Timeout));
        assert!(!started);
    }

    #[test]
    fn test_approval_discard_rotates_only_piece_channels() {
        let inbox =
            Inbox::new(Url::parse("https://relay.example/inbox").unwrap(), [8; 32]).unwrap();
        let a = inbox.seal(&vec![1; PART * 2]).unwrap();
        let b = inbox.seal(&[2; PART]).unwrap();
        let mut abandoned = Abandoned::default();
        for body in [&inbox.seal(&[3; 110]).unwrap(), &a, &b] {
            abandoned.add(&inbox, body).unwrap();
        }
        let a = Index::new(&a).unwrap();
        let b = Index::new(&b).unwrap();
        let expected = [(&a, 0), (&b, 0), (&a, 1), (&b, 1), (&a, 2)]
            .map(|(index, i)| index.piece(&inbox, i).unwrap());
        assert!(abandoned.channels().eq(expected));
        let mut exclusive = Abandoned::default();
        exclusive.add_exclusive_root(&inbox).unwrap();
        assert!(exclusive.channels().eq([inbox.channel().unwrap()]));
    }

    #[tokio::test]
    async fn test_approval_discard_stops_on_the_first_request_timeout() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct TimedOut(AtomicUsize);
        impl InboxHttp for TimedOut {
            async fn request(
                &self,
                method: inbox_http::Method,
                _: Url,
            ) -> Result<inbox_http::RequestBuilder, Error> {
                assert_eq!(method, inbox_http::Method::DELETE);
                self.0.fetch_add(1, Ordering::Relaxed);
                Err(Error::Timeout)
            }
        }
        let client = TimedOut(AtomicUsize::new(0));
        let inbox =
            Inbox::new(Url::parse("https://relay.example/inbox").unwrap(), [8; 32]).unwrap();
        let mut abandoned = Abandoned::default();
        abandoned
            .add(&inbox, &inbox.seal(&vec![0; PART * 8]).unwrap())
            .unwrap();
        assert_eq!(abandoned.discard(&client).await, Err(Error::Timeout));
        assert!((1..=PARALLEL).contains(&client.0.load(Ordering::Relaxed)));
    }
}
