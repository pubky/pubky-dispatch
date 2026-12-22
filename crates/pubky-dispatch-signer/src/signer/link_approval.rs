//! Approving an app from its sign-in link, saved from the user's yes until the grant
//! (Dispatch spec 12.1, Dispatch wire 3.10.1).
//!
//! The host shows [`Signer::review_link`] to the user and passes the confirmed review to
//! [`Signer::approve_link`]. The signer saves the approval, delivers and publishes the version
//! that lists the app, posts the sealed claim to the link's relay, and asks the host for the
//! Pubky grant. A host that stopped anywhere in between calls [`Signer::resume_approvals`] at
//! its next start: it continues from the step that was saved and asks the user nothing.
//!
//! The step is saved before its effect, so no stop repeats an effect that must happen once:
//!
//! - the yes, before anything is signed: a claim already signed for the request is used, and
//!   never signed again;
//! - the sealed claim, before its first POST: later POSTs send the same bytes;
//! - the attempt, before the grant: a grant whose outcome isn't known is never asked for
//!   again.

use std::sync::Arc;
use std::time::Duration;

use pubky_dispatch_client::approval::{Abandoned, ApprovalLink, Error as RelayError, InboxHttp};
use pubky_dispatch_core::records::AppRequestStep;

use super::{AppReview, ApprovalConsent, ApprovedRequest, RunDue, Signer};
use crate::error::{RecordsFault, Refusal, Result, SignerError};
use crate::state::{ApprovalStep, Bytes, SavedApproval};

/// How long the user's yes stands (Dispatch wire 3.10.1).
const CONSENT_MS: u64 = 60 * 60 * 1000;

/// What the host does for an approval by a sign-in link: the relay's HTTP client and the Pubky
/// grant.
pub trait ApprovalHost: InboxHttp {
    /// The messages the relay stores for one sender, its quota (Dispatch wire 3.10.1).
    fn relay_slots(&self) -> usize {
        100
    }

    /// Approve the Pubky grant of the sign-in `link` for exactly `caps`, with the Pubky SDK's
    /// `PubkySigner::approve_auth_with_capabilities`. The claim is on the relay already: deliver
    /// no claim here. The call has less than a minute, and is dropped after it.
    ///
    /// Answer [`GrantOutcome::NotSent`] only when nothing of the grant left the device.
    fn approve_grant(&self, link: &str, caps: &str) -> impl Future<Output = GrantOutcome> + Send;
}

/// What the host knows of a grant it was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantOutcome {
    /// The grant was made.
    Done,
    /// Nothing was sent. The signer may ask again.
    NotSent,
    /// The grant may have been made. The signer never asks for it again.
    Unknown,
}

/// How far an approval by a sign-in link is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// The app is approved, and its grant was made.
    Completed,
    /// The approval is saved and not finished: [`Signer::resume_approvals`] continues it while
    /// the user's yes stands, one hour.
    Pending,
    /// The app is approved, and its grant may have been made. It is never repeated: the user
    /// checks in the app, and signs in from it again if it isn't connected.
    Unconfirmed,
    /// The approval ended without a grant: its hour is over, the app was cut off, the terms
    /// changed or the relay can't take the claim. The user signs in from the app again.
    Dropped,
}

/// One approval [`Signer::resume_approvals`] continued or ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResumedApproval {
    /// The app.
    pub app_id: [u8; 16],
    /// How far its approval is.
    pub outcome: ApprovalOutcome,
}

/// What [`Signer::resume_approvals`] did.
#[derive(Debug)]
pub struct ResumedApprovals {
    /// The approvals it found unfinished. One without a known grant outcome is reported by
    /// each call until its hour is over.
    pub approvals: Vec<ResumedApproval>,
    /// The answer of [`Signer::run_due`], which ran after them.
    pub due: Result<RunDue>,
}

/// The sealed claims that may be on their relays, and that no grant followed.
type Leftovers = Vec<(ApprovalLink, Bytes)>;

impl SavedApproval {
    /// Whether the user's yes no longer stands at the device time `now`.
    fn lapsed(&self, now: u64) -> bool {
        now.abs_diff(self.approved_at) >= CONSENT_MS
    }
}

impl Signer {
    /// Read an app's sign-in link and review its request, as [`Signer::review`] does, for
    /// [`Signer::approve_link`]. The link holds the sign-in's secret: never log it.
    ///
    /// # Errors
    ///
    /// [`Refusal::AppRequest`] for a link that is malformed, whose request doesn't belong to it,
    /// or that names another identity; otherwise as [`Signer::review`].
    pub fn review_link(&self, link: &str) -> Result<AppReview> {
        let parsed = self.parse_link(link)?;
        let mut review = self.review(parsed.request().signed(), parsed.auth())?;
        review.link = Some(link.to_owned().into());
        Ok(review)
    }

    /// Approve the app of a review by [`Signer::review_link`] the user accepted, and finish the
    /// approval: deliver and publish the version that lists the app, post its claim to the
    /// link's relay, then have `host` make the grant (Dispatch wire 3.10.1).
    ///
    /// The approval is saved first, so a call that is cut off anywhere is continued by
    /// [`Signer::resume_approvals`]. The same link approved again continues its one approval,
    /// for one hour from the new yes and with the paths declined now, until its grant is
    /// attempted; after that this answers how it ended and repeats nothing.
    ///
    /// # Errors
    ///
    /// The approval isn't kept: a refusal of [`Signer::approve`] before anything was signed, or
    /// [`SignerError::NotNamed`] and [`Refusal::RecordsBehind`] when this install isn't the
    /// signer. Any other failure on the way is [`ApprovalOutcome::Pending`], but for the store's
    /// own ([`SignerError::Store`]), after which [`Signer::resume_approvals`] continues what
    /// was saved.
    pub async fn approve_link(
        &mut self,
        review: AppReview,
        host: &impl ApprovalHost,
    ) -> Result<ApprovalOutcome> {
        self.refresh().await?;
        self.check_named()?;
        let link = review
            .link
            .as_ref()
            .ok_or_else(|| refused("the review has no sign-in link"))?
            .to_string();
        let request = review.request_hash();
        let now = self.env.clock.now_ms();
        let earlier = self.saved(&request).filter(|saved| !saved.lapsed(now));
        let step = match earlier.map(|saved| saved.step.clone()) {
            Some(ApprovalStep::Granted) => return Ok(ApprovalOutcome::Completed),
            Some(ApprovalStep::Attempted) => return Ok(ApprovalOutcome::Unconfirmed),
            Some(ApprovalStep::Sealed {
                sealed, not_before, ..
            }) => ApprovalStep::Sealed {
                link,
                sealed,
                not_before,
            },
            Some(ApprovalStep::Confirmed { .. }) | None => ApprovalStep::Confirmed {
                link,
                consent: Box::new(review.consent()),
            },
        };
        let mut state = self.state.clone();
        // A claim signed for the request already is granted with what the user declines now.
        for claim in state.claims.iter_mut().filter(|c| c.request == request) {
            claim.caps = review.granted_caps();
        }
        state.approvals.retain(|saved| saved.request != request);
        state.approvals.push(SavedApproval {
            request,
            app_id: review.app_id,
            approved_at: now,
            step,
        });
        self.commit(state, self.flow.clone()).await?;

        let mut leftovers = Leftovers::new();
        let finished = self.finish(&request, host, &mut leftovers).await;
        discard(leftovers, host).await;
        match finished {
            Err(SignerError::Store(error)) => Err(error.into()),
            Err(_) if self.saved(&request).is_some() => Ok(ApprovalOutcome::Pending),
            finished => finished,
        }
    }

    /// Continue every approval that [`Signer::approve_link`] left unfinished, end those whose
    /// hour is over or whose app was cut off, then run the periodic work of
    /// [`Signer::run_due`]. A host calls this at start and on return to the foreground, in
    /// place of `run_due`. It needs nothing from the user, and never restores this install or
    /// takes the signer's role over.
    ///
    /// # Errors
    ///
    /// [`SignerError::NotNamed`], [`Refusal::RecordsBehind`] or [`Refusal::Erased`] when this
    /// install isn't the signer: no approval is sent or kept. The store's error when the ended
    /// approvals couldn't be removed. A failure of one approval leaves it
    /// [`ApprovalOutcome::Pending`], and one of the periodic work is in
    /// [`ResumedApprovals::due`].
    pub async fn resume_approvals(&mut self, host: &impl ApprovalHost) -> Result<ResumedApprovals> {
        self.refresh().await?;
        self.check_named()?;
        let mut approvals = Vec::new();
        let mut leftovers = Leftovers::new();
        self.end_approvals(&mut approvals, &mut leftovers).await?;
        let open: Vec<_> = self
            .state
            .approvals
            .iter()
            .filter(|saved| saved.step != ApprovalStep::Granted)
            .map(|saved| (saved.request, saved.app_id))
            .collect();
        for (request, app_id) in open {
            let outcome = match self.finish(&request, host, &mut leftovers).await {
                Ok(outcome) => outcome,
                Err(_) => {
                    self.check_named()?;
                    match self.saved(&request) {
                        Some(_) => ApprovalOutcome::Pending,
                        None => ApprovalOutcome::Dropped,
                    }
                }
            };
            approvals.push(ResumedApproval { app_id, outcome });
        }
        let due = self.run_due().await;
        discard(leftovers, host).await;
        Ok(ResumedApprovals { approvals, due })
    }

    /// Remove the approvals whose hour is over or whose app the records cut off, without any
    /// request: a claim signed for one stays with the records, which release it to nobody.
    async fn end_approvals(
        &mut self,
        ended: &mut Vec<ResumedApproval>,
        leftovers: &mut Leftovers,
    ) -> Result<()> {
        let now = self.env.clock.now_ms();
        let mut state = self.state.clone();
        let (over, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut state.approvals)
            .into_iter()
            .partition(|saved| saved.lapsed(now) || self.state.cut_off(&saved.app_id));
        if over.is_empty() {
            return Ok(());
        }
        state.approvals = kept;
        self.commit(state, self.flow.clone()).await?;
        for saved in over {
            let outcome = match saved.step {
                ApprovalStep::Granted => continue,
                ApprovalStep::Attempted if !self.state.cut_off(&saved.app_id) => {
                    ApprovalOutcome::Unconfirmed
                }
                ApprovalStep::Sealed { link, sealed, .. } => {
                    leftovers.extend(self.parse_link(&link).ok().map(|link| (link, sealed)));
                    ApprovalOutcome::Dropped
                }
                ApprovalStep::Attempted | ApprovalStep::Confirmed { .. } => {
                    ApprovalOutcome::Dropped
                }
            };
            ended.push(ResumedApproval {
                app_id: saved.app_id,
                outcome,
            });
        }
        Ok(())
    }

    /// Take the saved approval of `request` as far as it goes.
    async fn finish(
        &mut self,
        request: &[u8; 32],
        host: &impl ApprovalHost,
        leftovers: &mut Leftovers,
    ) -> Result<ApprovalOutcome> {
        // Before any retry, the signer's own work: a version in flight is delivered and
        // published first (Dispatch wire 3.10.1). A claim signed earlier is sent only once the
        // copies show that this install is still the signer; signing one checks that itself.
        self.resume().await?;
        if self.holds_claim(request)? {
            self.ready().await?;
        }
        Box::pin(self.seal_confirmed(request)).await?;
        let Some(saved) = self.saved(request).cloned() else {
            return Ok(ApprovalOutcome::Dropped);
        };
        let (link, sealed) = match &saved.step {
            ApprovalStep::Granted => return Ok(ApprovalOutcome::Completed),
            ApprovalStep::Attempted => return Ok(ApprovalOutcome::Unconfirmed),
            // Its claim is signed and still withheld.
            ApprovalStep::Confirmed { .. } => return Ok(ApprovalOutcome::Pending),
            ApprovalStep::Sealed { link, sealed, .. } => (self.parse_link(link)?, sealed),
        };
        if let Some(outcome) = Box::pin(self.send_sealed(&saved, &link, host)).await? {
            return Ok(outcome);
        }
        self.end(request).await?;
        leftovers.push((link, sealed.clone()));
        Ok(ApprovalOutcome::Dropped)
    }

    /// Have the claim of a confirmed approval signed and released, then seal it and save the
    /// box. Nothing changes for an approval at another step, or one whose claim is withheld.
    async fn seal_confirmed(&mut self, request: &[u8; 32]) -> Result<()> {
        let Some(ApprovalStep::Confirmed { link, consent }) =
            self.saved(request).map(|saved| saved.step.clone())
        else {
            return Ok(());
        };
        let parsed = self.parse_link(&link)?;
        let issued = match self.approved(request)? {
            Some(issued) => issued,
            None if self.holds_claim(request)? => return Ok(()),
            None => self.approve_confirmed(request, &parsed, &consent).await?,
        };
        let sealed = parsed
            .inbox()
            .seal(&issued.claim)
            .map_err(|_| RecordsFault::Invariant("the claim can't be sealed"))?;
        self.save_step(
            request,
            ApprovalStep::Sealed {
                link,
                sealed: Bytes(sealed),
                not_before: 0,
            },
        )
        .await
    }

    /// Approve `request`, for which no claim is held, with the consent saved for it. A refusal
    /// ends the approval, as does the Dispatch refusing its version for good: neither is tried
    /// again without the user.
    async fn approve_confirmed(
        &mut self,
        request: &[u8; 32],
        link: &ApprovalLink,
        consent: &ApprovalConsent,
    ) -> Result<ApprovedRequest> {
        let signed_through = self.state.signed_through;
        let review = self
            .review(link.request().signed(), link.auth())
            .and_then(|current| consent.apply_to(current));
        let approved = match review {
            Ok(review) => self.approve(review).await,
            Err(error) => Err(error),
        };
        if let Err(error) = &approved
            && (matches!(error, SignerError::Refused(_))
                || self.state.signed_through != signed_through)
            && matches!(self.holds_claim(request), Ok(false))
        {
            self.end(request).await?;
        }
        approved
    }

    /// Post the sealed claim of `saved` to the relay of `link`, then have `host` make the grant,
    /// which is asked for once at most while its outcome isn't known. `None` when the claim may
    /// not be sent, or not again.
    async fn send_sealed(
        &mut self,
        saved: &SavedApproval,
        link: &ApprovalLink,
        host: &impl ApprovalHost,
    ) -> Result<Option<ApprovalOutcome>> {
        let ApprovalStep::Sealed {
            link: text,
            sealed,
            not_before,
        } = &saved.step
        else {
            return Ok(None);
        };
        let request = &saved.request;
        let Some(issued) = self.released(request, link, sealed)? else {
            return Ok(None);
        };
        if self.env.clock.now_ms() < *not_before {
            return Ok(Some(ApprovalOutcome::Pending));
        }
        let clock = Arc::clone(&self.env.clock);
        let left = || {
            let age = clock.now_ms().abs_diff(saved.approved_at);
            Duration::from_millis(CONSENT_MS.saturating_sub(age))
        };
        let posted = link
            .inbox()
            .post_sealed(host, &sealed.0, host.relay_slots(), left)
            .await;
        let window = match posted {
            Ok(window) => window,
            Err(error) if refused_for_good(&error) => return Ok(None),
            Err(error) => {
                if let Some(wait) = error.backoff() {
                    let wait = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
                    let step = ApprovalStep::Sealed {
                        link: text.clone(),
                        sealed: sealed.clone(),
                        not_before: self.env.clock.now_ms().saturating_add(wait),
                    };
                    self.save_step(request, step).await?;
                }
                return Ok(Some(ApprovalOutcome::Pending));
            }
        };
        if self.released(request, link, sealed)?.as_ref() != Some(&issued) {
            return Ok(None);
        }
        if window.check_grant(left()).is_err() {
            return Ok(Some(ApprovalOutcome::Pending));
        }

        // The claim was delivered, so it goes with the commit that records the attempt.
        let before = self.state.clone();
        let mut state = before.clone();
        state.claims.retain(|claim| &claim.request != request);
        set_step(&mut state.approvals, request, ApprovalStep::Attempted);
        self.commit(state, self.flow.clone()).await?;
        let grant = match window.check_grant(left()) {
            Ok(()) => window
                .run(left, host.approve_grant(text, &issued.caps))
                .await
                .unwrap_or(GrantOutcome::Unknown),
            Err(_) => GrantOutcome::NotSent,
        };
        Ok(Some(match grant {
            GrantOutcome::Done => {
                self.save_step(request, ApprovalStep::Granted).await?;
                ApprovalOutcome::Completed
            }
            GrantOutcome::NotSent => {
                self.commit(before, self.flow.clone()).await?;
                ApprovalOutcome::Pending
            }
            GrantOutcome::Unknown => ApprovalOutcome::Unconfirmed,
        }))
    }

    /// The approval of `request` while the signer releases exactly the claim `sealed` holds.
    fn released(
        &self,
        request: &[u8; 32],
        link: &ApprovalLink,
        sealed: &Bytes,
    ) -> Result<Option<ApprovedRequest>> {
        let Ok(claim) = link.inbox().open_saved(&sealed.0) else {
            return Ok(None);
        };
        Ok(self
            .approved(request)?
            .filter(|issued| issued.claim == claim))
    }

    /// The saved approval of `request`.
    fn saved(&self, request: &[u8; 32]) -> Option<&SavedApproval> {
        self.state.approvals.iter().find(|a| &a.request == request)
    }

    /// Commit `step` as the step of the approval of `request`.
    async fn save_step(&mut self, request: &[u8; 32], step: ApprovalStep) -> Result<()> {
        let mut state = self.state.clone();
        set_step(&mut state.approvals, request, step);
        self.commit(state, self.flow.clone()).await
    }

    /// Remove the approval of `request`.
    async fn end(&mut self, request: &[u8; 32]) -> Result<()> {
        let mut state = self.state.clone();
        state.approvals.retain(|saved| &saved.request != request);
        self.commit(state, self.flow.clone()).await
    }

    /// Read `link`, for this identity. A proposed Dispatch may use the port of the signer's own,
    /// which the operator allowed it (Dispatch wire 7.1). An enrolled identity keeps its Dispatch,
    /// so the proposal is only checked.
    fn parse_link(&self, link: &str) -> Result<ApprovalLink> {
        let port = port_of(&self.service()?.origin);
        let parsed = ApprovalLink::parse_with_ports(link, port.as_slice())
            .map_err(|error| refused(&error.to_string()))?;
        if parsed
            .expected_signer()
            .is_some_and(|identity| *identity != self.state.identity)
        {
            return Err(refused("the sign-in link names another identity"));
        }
        Ok(parsed)
    }
}

/// The port `origin` names, if any (Dispatch wire 7.1).
fn port_of(origin: &str) -> Option<u16> {
    origin.rsplit(':').next()?.parse().ok()
}

/// A sign-in link the signer can't take, for `reason`.
fn refused(reason: &str) -> SignerError {
    Refusal::AppRequest {
        step: AppRequestStep::Request,
        reason: reason.to_owned(),
    }
    .into()
}

/// Set the step of the approval of `request` among `approvals`.
fn set_step(approvals: &mut [SavedApproval], request: &[u8; 32], step: ApprovalStep) {
    if let Some(saved) = approvals.iter_mut().find(|a| &a.request == request) {
        saved.step = step;
    }
}

/// Whether the relay would refuse the same bytes again (Dispatch wire 3.10.1).
fn refused_for_good(error: &RelayError) -> bool {
    matches!(
        error,
        RelayError::Capacity
            | RelayError::InvalidClaim
            | RelayError::Oversized { .. }
            | RelayError::Server { status: 413, .. }
    )
}

/// Delete what ended approvals may have left on their relays, in one bounded pass for each; the
/// rest expires there. The original channel is certain to be only this signer's when the link
/// names its identity: otherwise another identity's approval could use it (Dispatch wire
/// 3.10.1).
async fn discard(leftovers: Leftovers, host: &impl ApprovalHost) {
    for (link, sealed) in leftovers {
        let mut abandoned = Abandoned::default();
        let mut queued = abandoned.add(link.inbox(), &sealed.0);
        if link.expected_signer().is_some() {
            queued = queued.and(abandoned.add_exclusive_root(link.inbox()));
        }
        if queued.is_ok() {
            let _ = abandoned.discard(host).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_link_approval_takes_the_port_of_its_own_dispatch() {
        assert_eq!(port_of("https://dispatch.example:8443"), Some(8443));
        assert_eq!(port_of("https://dispatch.example"), None);
    }

    #[test]
    fn test_link_approval_hides_its_link_and_lapses() {
        let saved = SavedApproval {
            request: [1; 32],
            app_id: [2; 16],
            approved_at: 5,
            step: ApprovalStep::Sealed {
                link: "pubkyauth://signin_grant?secret=hidden".into(),
                sealed: Bytes(vec![3; 40]),
                not_before: 0,
            },
        };
        let shown = format!("{saved:?}");
        assert!(shown.contains("app_id") && !shown.contains("hidden"));
        // One hour from the yes, whichever way the device clock went.
        assert!(!saved.lapsed(5) && !saved.lapsed(4 + CONSENT_MS));
        assert!(saved.lapsed(5 + CONSENT_MS));
    }
}
