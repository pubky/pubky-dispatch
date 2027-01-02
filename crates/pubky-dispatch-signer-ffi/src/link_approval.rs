//! Approving an app from its sign-in link (Dispatch spec 12.1, Dispatch wire 3.10.1).
//!
//! [`Signer::review_link`] returns the [`ReviewedApp`] to show the user, and
//! [`ReviewedApp::approve_link`] finishes the approval: the signer saves it, delivers the
//! version, posts the claim to the link's relay and asks the host for the grant.
//! [`Signer::resume_approvals`] continues what was interrupted, then runs the periodic work.
//!
//! See the [signer host guide](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md),
//! section 2.5.

use crate::approval::take_review;
use crate::relay::{RelayClient, check_relay};
use crate::runtime::{OffWorkers, host_call};
use crate::{ReviewedApp, RunDueView, Signer, SignerFfiError};
use inbox_http::{Method, RequestBuilder};
use pubky_dispatch_client::approval::{Error as RelayError, InboxHttp};
use pubky_dispatch_signer::{
    ApprovalHost, ApprovalOutcome, GrantOutcome, ResumedApproval, ResumedApprovals,
};
use std::fmt;
use std::sync::Arc;
use url::Url;
use zeroize::Zeroizing;

/// What the host knows of a grant it was asked for and that didn't fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum GrantAnswer {
    /// The Homeserver confirmed the grant.
    Done,
    /// Nothing of the grant left the device. The signer may ask again.
    NotSent,
}

/// The grant may have been made: a timeout, a lost connection or any other failure once it
/// was sent. The signer never asks for it again (Dispatch wire 3.10.1).
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum GrantFailure {
    /// The outcome isn't known.
    #[error("the grant's outcome is unknown")]
    Unknown,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for GrantFailure {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unknown
    }
}

/// Makes the Pubky grants of approved apps, with the host's Pubky client.
#[uniffi::export(callback_interface)]
#[async_trait::async_trait]
pub trait HostGrants: Send + Sync {
    /// Approve the grant of the sign-in `link` for exactly `caps`, with the Pubky SDK's
    /// `approve_auth_with_capabilities`. The claim is on the relay already: deliver none here.
    /// Make it with the key of the identity whose signer asks ([`Signer::identity`]): a link
    /// needn't name one. The link holds the sign-in's secret: never log it. Any exception counts as
    /// [`GrantFailure::Unknown`], and so does an answer after the minute the delivery has. The
    /// call is never cancelled: past that minute, or once the signer was shut down, it goes on
    /// to its end. So return only when the request is really over, and give that request a
    /// limit of its own.
    async fn approve_grant(&self, link: String, caps: String) -> Result<GrantAnswer, GrantFailure>;
}

/// How far an approval by a sign-in link is (Dispatch wire 3.10.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum LinkApprovalOutcome {
    /// The app is approved, and its grant was made.
    Completed,
    /// The approval is saved and not finished: [`Signer::resume_approvals`] continues it while
    /// the user's yes stands, one hour.
    Pending,
    /// The app is approved, and its grant may have been made. It is never repeated: the user
    /// checks in the app, and signs in from it again if it isn't connected.
    Unconfirmed,
    /// The approval ended without a grant: its hour is over, the app was cut off, the terms
    /// changed, an alarm holds back a claim that may be on the relay, or the relay can't take
    /// the claim. The user signs in from the app again.
    Dropped,
}

impl From<ApprovalOutcome> for LinkApprovalOutcome {
    fn from(outcome: ApprovalOutcome) -> Self {
        match outcome {
            ApprovalOutcome::Completed => Self::Completed,
            ApprovalOutcome::Pending => Self::Pending,
            ApprovalOutcome::Unconfirmed => Self::Unconfirmed,
            ApprovalOutcome::Dropped => Self::Dropped,
        }
    }
}

/// One approval [`Signer::resume_approvals`] continued or ended.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ResumedApprovalView {
    /// The 16-byte App ID.
    pub app_id: Vec<u8>,
    /// How far its approval is.
    pub outcome: LinkApprovalOutcome,
}

impl fmt::Debug for ResumedApprovalView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumedApprovalView(..)")
    }
}

impl From<ResumedApproval> for ResumedApprovalView {
    fn from(resumed: ResumedApproval) -> Self {
        Self {
            app_id: resumed.app_id.to_vec(),
            outcome: resumed.outcome.into(),
        }
    }
}

/// What [`Signer::resume_approvals`] did.
#[derive(uniffi::Record)]
pub struct ResumedApprovalsView {
    /// The approvals it found unfinished. One without a known grant outcome is reported by
    /// each call until its hour is over or the app is revoked.
    pub approvals: Vec<ResumedApprovalView>,
    /// What the periodic work left, as [`Signer::run_due`] answers it. `None` when it failed.
    pub due: Option<RunDueView>,
    /// The failure of the periodic work, handled as one of [`Signer::run_due`].
    pub due_error: Option<SignerFfiError>,
}

impl fmt::Debug for ResumedApprovalsView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResumedApprovalsView(..)")
    }
}

impl From<ResumedApprovals> for ResumedApprovalsView {
    fn from(resumed: ResumedApprovals) -> Self {
        let (due, due_error) = match resumed.due {
            Ok(due) => (Some(due.into()), None),
            Err(error) => (None, Some(error.into())),
        };
        Self {
            approvals: resumed.approvals.into_iter().map(Into::into).collect(),
            due,
            due_error,
        }
    }
}

/// The relay's client and the host's grants.
struct LinkHost {
    relay: &'static RelayClient,
    grants: Arc<OffWorkers<Box<dyn HostGrants>>>,
}

impl LinkHost {
    fn new(grants: Box<dyn HostGrants>) -> Result<Self, SignerFfiError> {
        let relay = RelayClient::shared()?;
        let grants = Arc::new(OffWorkers::new(grants));
        Ok(Self { relay, grants })
    }
}

impl InboxHttp for LinkHost {
    async fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, RelayError> {
        self.relay.request(method, url).await
    }
}

impl ApprovalHost for LinkHost {
    async fn approve_grant(&self, link: &str, caps: &str) -> GrantOutcome {
        let (grants, link, caps) = (self.grants.clone(), link.to_owned(), caps.to_owned());
        match host_call(async move { grants.approve_grant(link, caps).await }).await {
            Some(Ok(GrantAnswer::Done)) => GrantOutcome::Done,
            Some(Ok(GrantAnswer::NotSent)) => GrantOutcome::NotSent,
            // A call that ended with no answer may have made the grant.
            Some(Err(GrantFailure::Unknown)) | None => GrantOutcome::Unknown,
        }
    }
}

#[uniffi::export]
impl Signer {
    /// Read an app's sign-in link and review its request, as [`Signer::review`] does, for the
    /// user to inspect and for [`ReviewedApp::approve_link`] (Dispatch wire 3.9, 3.10.1).
    ///
    /// A link whose relay isn't HTTPS on port 443, or is given by an address that isn't public,
    /// is refused as [`SignerFfiError::InvalidInput`]: the signer would never deliver the claim
    /// to it. A relay's name is looked up only for the delivery: where it leads to such an
    /// address, the approval stays pending and lapses after its hour.
    ///
    /// The link holds the sign-in's secret: never log it. The argument is wiped after use, and
    /// the handle keeps a copy until its review is used or the handle is dropped. A signer
    /// call, which waits its turn behind the call the signer is running: never awaited from
    /// inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn review_link(&self, link: String) -> Result<Arc<ReviewedApp>, SignerFfiError> {
        let link = Zeroizing::new(link);
        let review = self
            .call(move |signer| {
                Box::pin(async move {
                    let review = signer.review_link(&link)?;
                    check_relay(&link)?;
                    Ok(review)
                })
            })
            .await?;
        Ok(ReviewedApp::new(review, self))
    }

    /// Continue every approval that [`ReviewedApp::approve_link`] left unfinished, end those
    /// that are over, then run the periodic work of [`Signer::run_due`] (Dispatch wire 3.10.1).
    /// A host calls this at start and on return to the foreground, in place of `run_due`.
    ///
    /// It asks the user nothing, and never restores this install or takes the signer's role
    /// over: on an install that isn't the signer it answers [`SignerFfiError::NotNamed`], and
    /// no approval is sent or kept. `grants` makes the grants still to be made, and is let go when the call
    /// and the last grant it asked for have ended. A signer call, which waits its turn behind the
    /// call the signer is running: never awaited from inside a host callback of this signer,
    /// `grants` included
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn resume_approvals(
        &self,
        grants: Box<dyn HostGrants>,
    ) -> Result<ResumedApprovalsView, SignerFfiError> {
        self.call(move |signer| {
            Box::pin(async move {
                let host = LinkHost::new(grants)?;
                Ok(signer.resume_approvals(&host).await?.into())
            })
        })
        .await
    }
}

#[uniffi::export]
impl ReviewedApp {
    /// Approve this app after the user confirmed it, and finish the approval: deliver and
    /// publish the version that lists the app, post its claim to the link's relay, then have
    /// `grants` make the grant (Dispatch spec 12.1, Dispatch wire 3.10.1). The review must come
    /// from [`Signer::review_link`]: one of [`Signer::review`] has no link and is refused.
    ///
    /// The approval is saved before its first effect. One that is refused, or made on an
    /// install that isn't the signer, isn't kept. Any other failure on the way answers
    /// [`LinkApprovalOutcome::Pending`], but for the store's own: after that, or a call that
    /// was cut off, [`Signer::resume_approvals`] continues what was saved. After
    /// [`SignerFfiError::HandedOver`] nothing is left to continue. The same link approved again
    /// continues its one approval, and once its grant was attempted answers how it ended.
    ///
    /// Consumes this handle's review once the call enters its signer's turn, as
    /// [`Self::approve`] does. A call of its signer, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of that signer, `grants`
    /// included
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn approve_link(
        &self,
        grants: Box<dyn HostGrants>,
    ) -> Result<LinkApprovalOutcome, SignerFfiError> {
        let held = Arc::clone(&self.review);
        self.signer
            .call(move |signer| {
                Box::pin(async move {
                    let host = LinkHost::new(grants)?;
                    let review = take_review(&held)?;
                    Ok(signer.approve_link(review, &host).await?.into())
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_link_approval_views_redact_and_map_every_outcome() {
        let outcomes = [
            (ApprovalOutcome::Completed, LinkApprovalOutcome::Completed),
            (ApprovalOutcome::Pending, LinkApprovalOutcome::Pending),
            (
                ApprovalOutcome::Unconfirmed,
                LinkApprovalOutcome::Unconfirmed,
            ),
            (ApprovalOutcome::Dropped, LinkApprovalOutcome::Dropped),
        ];
        let approvals = outcomes.map(|(outcome, _)| ResumedApproval {
            app_id: [7; 16],
            outcome,
        });
        let view = ResumedApprovalsView::from(ResumedApprovals {
            approvals: approvals.to_vec(),
            due: Err(pubky_dispatch_signer::Refusal::NotSetUp.into()),
        });
        let mapped: Vec<_> = view.approvals.iter().map(|a| a.outcome).collect();
        assert_eq!(mapped, outcomes.map(|(_, mapped)| mapped));
        assert!(view.approvals.iter().all(|a| a.app_id == [7; 16]));
        assert!(view.due.is_none());
        assert!(matches!(
            view.due_error,
            Some(SignerFfiError::Refused { .. })
        ));
        assert_eq!(format!("{view:?}"), "ResumedApprovalsView(..)");
        assert_eq!(
            format!("{:?}", view.approvals[0]),
            "ResumedApprovalView(..)"
        );
    }

    #[test]
    fn test_link_approval_reads_an_unexpected_exception_as_an_unknown_grant() {
        let thrown = uniffi::UnexpectedUniFFICallbackError::new("private callback text");
        let failure = GrantFailure::from(thrown);
        assert!(matches!(failure, GrantFailure::Unknown));
        assert!(!format!("{failure} {failure:?}").contains("private"));
    }

    #[cfg(feature = "test-fixtures")]
    mod scripted {
        use super::*;
        use crate::restore::tests::{Home, Vault, bounded, signing};
        use crate::{FixtureRelay, RefusalKind};
        use std::sync::Mutex;

        /// Answers each grant with the next answer it was given.
        #[derive(Clone, Default)]
        struct Grants {
            answers: Arc<Mutex<Vec<Result<GrantAnswer, GrantFailure>>>>,
            asked: Arc<Mutex<Vec<(String, String)>>>,
            /// Holds the next grant, if set: told as it begins, let go by the test.
            held: Arc<Mutex<Option<Arc<HeldGrant>>>>,
        }

        #[derive(Default)]
        struct HeldGrant {
            entered: tokio::sync::Notify,
            release: tokio::sync::Notify,
            ended: tokio::sync::Notify,
        }

        impl Grants {
            fn answering(&self, answer: Result<GrantAnswer, GrantFailure>) -> Box<Self> {
                self.answers.lock().unwrap().push(answer);
                self.boxed()
            }

            fn boxed(&self) -> Box<Self> {
                Box::new(self.clone())
            }

            fn asked(&self) -> Vec<(String, String)> {
                self.asked.lock().unwrap().clone()
            }
        }

        #[async_trait::async_trait]
        impl HostGrants for Grants {
            async fn approve_grant(
                &self,
                link: String,
                caps: String,
            ) -> Result<GrantAnswer, GrantFailure> {
                self.asked.lock().unwrap().push((link, caps));
                let answer = self.answers.lock().unwrap().remove(0);
                let held = self.held.lock().unwrap().take();
                if let Some(held) = held {
                    held.entered.notify_one();
                    held.release.notified().await;
                    held.ended.notify_one();
                }
                answer
            }
        }

        fn outcomes(view: &ResumedApprovalsView) -> Vec<LinkApprovalOutcome> {
            assert!(view.due.is_some() && view.due_error.is_none());
            view.approvals.iter().map(|a| a.outcome).collect()
        }

        #[tokio::test]
        async fn test_link_approval_is_resumed_until_its_one_grant_is_made() {
            bounded(async {
                let (service, signer, host) = signing(&Home::default()).await;
                let relay = FixtureRelay::new().unwrap();
                let link = relay.sign_in_link(true).unwrap();
                let grants = Grants::default();

                let review = signer.review_link(link.clone()).await.unwrap();
                let summary = review.summary().unwrap();
                let declined = summary.grant_paths[1].path.clone();
                review.decline(vec![declined.clone()]).unwrap();
                relay.refuse_posts(true);
                let approved = review.approve_link(grants.boxed()).await.unwrap();
                assert_eq!(approved, LinkApprovalOutcome::Pending);
                assert_eq!((relay.posts(), grants.asked().len()), (0, 0));
                assert!(matches!(
                    review.approve_link(grants.boxed()).await,
                    Err(SignerFfiError::InvalidInput { .. })
                ));

                // The approval outlives its signer.
                signer.shutdown().await.unwrap();
                let reopened = service.open_signer(Box::new(Vault), host.boxed()).await;
                let signer = reopened.unwrap();
                relay.refuse_posts(false);
                let unsent = grants.answering(Ok(GrantAnswer::NotSent));
                let resumed = signer.resume_approvals(unsent).await.unwrap();
                assert_eq!(outcomes(&resumed), [LinkApprovalOutcome::Pending]);
                assert_eq!(resumed.approvals[0].app_id, summary.app_id);
                assert_eq!(grants.asked().len(), 1);
                let (posts, channels) = (relay.posts(), relay.channels());
                let done = grants.answering(Ok(GrantAnswer::Done));
                let resumed = signer.resume_approvals(done).await.unwrap();
                assert_eq!(outcomes(&resumed), [LinkApprovalOutcome::Completed]);
                // The same sealed claim was posted again.
                assert_eq!((relay.posts(), relay.channels()), (2 * posts, channels));
                assert!(channels > 0);

                let resumed = signer.resume_approvals(grants.boxed()).await.unwrap();
                assert_eq!(outcomes(&resumed), []);
                let caps = summary.asked_caps.replace(&format!(",{declined}:rw"), "");
                assert!(!caps.contains(&declined));
                assert_eq!(grants.asked(), vec![(link, caps); 2]);
                signer.shutdown().await.unwrap();
            })
            .await;
        }

        #[tokio::test]
        async fn test_link_approval_never_repeats_a_grant_that_may_have_been_made() {
            bounded(async {
                let (_service, signer, _host) = signing(&Home::default()).await;
                let relay = FixtureRelay::new().unwrap();
                let link = relay.sign_in_link(true).unwrap();
                let grants = Grants::default();
                let review = signer.review_link(link.clone()).await.unwrap();
                // What the host's code throws beyond `GrantFailure` arrives as this error.
                let thrown = uniffi::UnexpectedUniFFICallbackError::new("private callback text");
                let failing = grants.answering(Err(thrown.into()));
                let approved = review.approve_link(failing).await.unwrap();
                assert_eq!(approved, LinkApprovalOutcome::Unconfirmed);
                let resumed = signer.resume_approvals(grants.boxed()).await.unwrap();
                assert_eq!(outcomes(&resumed), [LinkApprovalOutcome::Unconfirmed]);
                // Nor when the user accepts the same link again.
                let again = signer.review_link(link).await.unwrap();
                let approved = again.approve_link(grants.boxed()).await.unwrap();
                assert_eq!(approved, LinkApprovalOutcome::Unconfirmed);
                assert_eq!(grants.asked().len(), 1);
                signer.shutdown().await.unwrap();
            })
            .await;
        }

        #[tokio::test]
        async fn test_link_approval_grant_outlives_its_call_and_its_late_answer_counts_for_nothing()
        {
            bounded(async {
                let (service, signer, host) = signing(&Home::default()).await;
                let relay = FixtureRelay::new().unwrap();
                let link = relay.sign_in_link(true).unwrap();
                let grants = Grants::default();
                let held = Arc::new(HeldGrant::default());
                *grants.held.lock().unwrap() = Some(held.clone());
                let review = signer.review_link(link).await.unwrap();
                let done = grants.answering(Ok(GrantAnswer::Done));
                let approving = tokio::spawn(async move { review.approve_link(done).await });
                held.entered.notified().await;
                signer.shutdown().await.unwrap();
                assert!(matches!(
                    approving.await.unwrap(),
                    Err(SignerFfiError::InvalidInput { .. })
                ));

                // The host's grant goes on to its end, and the signer never heard of it.
                held.release.notify_one();
                held.ended.notified().await;
                let reopened = service.open_signer(Box::new(Vault), host.boxed()).await;
                let signer = reopened.unwrap();
                let resumed = signer.resume_approvals(grants.boxed()).await.unwrap();
                assert_eq!(outcomes(&resumed), [LinkApprovalOutcome::Unconfirmed]);
                assert_eq!(grants.asked().len(), 1);
                signer.shutdown().await.unwrap();
            })
            .await;
        }

        #[tokio::test]
        async fn test_link_approval_is_dropped_once_its_app_is_revoked() {
            bounded(async {
                let (_service, signer, _host) = signing(&Home::default()).await;
                let relay = FixtureRelay::new().unwrap();
                let grants = Grants::default();
                let link = relay.sign_in_link(true).unwrap();
                let review = signer.review_link(link).await.unwrap();
                let app = review.summary().unwrap().app_id;
                relay.refuse_posts(true);
                let approved = review.approve_link(grants.boxed()).await.unwrap();
                assert_eq!(approved, LinkApprovalOutcome::Pending);
                let confirmed = crate::UserConfirmation::ShownAndConfirmed;
                signer.revoke(app, None, confirmed).await.unwrap();
                relay.refuse_posts(false);
                let resumed = signer.resume_approvals(grants.boxed()).await.unwrap();
                assert_eq!(outcomes(&resumed), [LinkApprovalOutcome::Dropped]);
                assert_eq!((relay.posts(), grants.asked().len()), (0, 0));
                signer.shutdown().await.unwrap();
            })
            .await;
        }

        #[tokio::test]
        async fn test_link_approval_refuses_a_forbidden_relay_at_the_review() {
            bounded(async {
                let (_service, signer, _host) = signing(&Home::default()).await;
                let relay = FixtureRelay::new().unwrap();
                let link = relay.sign_in_link(true).unwrap();
                signer.review_link(link.clone()).await.unwrap();
                // The same relay over HTTPS: a private address, on another port than 443.
                let link = link.replace("relay=http%3A", "relay=https%3A");
                let refused = signer.review_link(link).await.unwrap_err();
                assert!(!format!("{refused} {refused:?}").contains("127.0.0.1"));
                assert!(matches!(refused, SignerFfiError::InvalidInput { .. }));
                signer.shutdown().await.unwrap();
            })
            .await;
        }

        #[tokio::test]
        async fn test_link_approval_refuses_what_is_no_sign_in_link() {
            bounded(async {
                let (_service, signer, _host) = signing(&Home::default()).await;
                let grants = Grants::default();
                let refused = |error: SignerFfiError| {
                    assert!(!format!("{error} {error:?}").contains("hidden"));
                    let SignerFfiError::Refused { kind, reason, .. } = error else {
                        panic!("not a refusal: {error:?}");
                    };
                    assert_eq!(kind, RefusalKind::AppRequest);
                    assert!(!reason.unwrap().reason.contains("hidden"));
                };
                let malformed = "pubkyauth://signin_grant?secret=hidden".to_owned();
                refused(signer.review_link(malformed).await.unwrap_err());

                // A review of the request alone has no relay to post its claim to.
                let sample = crate::fixture_sample_app_request(true).unwrap();
                let review = signer.review(sample.request, sample.auth, sample.auth_secret);
                let approved = review.await.unwrap().approve_link(grants.boxed()).await;
                refused(approved.unwrap_err());
                assert!(grants.asked().is_empty());

                signer.shutdown().await.unwrap();
                assert!(matches!(
                    signer.resume_approvals(grants.boxed()).await,
                    Err(SignerFfiError::InvalidInput { reason }) if reason == "the signer is closed"
                ));
            })
            .await;
        }
    }
}
