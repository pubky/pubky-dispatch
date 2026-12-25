//! Approving an app (Dispatch spec 3.2, 3.5, 12.1; Dispatch wire 3.9, 3.10).
//!
//! [`Signer::review`] checks an app request the way Dispatch wire 3.9 orders it and returns what
//! the user is shown. [`Signer::approve`] then signs everything at once, sign once:
//!
//! - the certificate, with the scopes asked for and the Dispatch permissions the registered
//!   protocols' tables give them (Dispatch spec 3.2);
//! - the next `identity.json`, listing the app;
//! - the approval, holding the certificate, that document and the app's full key bundle
//!   sealed to its certified bundle key (Dispatch wire 3.10);
//! - its companion claim, bound to the auth request.
//!
//! It commits them together, then delivers and publishes the version as every version is
//! delivered. The claim is released to the host only once the Dispatch has taken that version,
//! so a claim never names a document the Dispatch refused. The auth request's secret is used to
//! sign the claim and isn't kept.
//!
//! A request from an app listed already, naming exactly the keys it is listed with, is a
//! renewal (Dispatch wire 3.9 step 5): [`AppReview::renews`] says so, for the user to see, and
//! [`Signer::approve`] renews the certificate with the scopes asked for, as [`Signer::renew`]
//! does (Dispatch wire 3.8). Its approval and claim hold the renewed certificate and the
//! renewing version, committed with it and released the same way. A listed App ID with
//! other keys is refused.
//!
//! With the `approval-inbox` feature, `Signer::review_link` and `Signer::approve_link` take the
//! app's sign-in link and do steps 3 to 6 below for the host, which only makes the grant, and
//! `Signer::resume_approvals` finishes what was interrupted (Dispatch wire 3.10.1).
//!
//! # What the host does, in this order
//!
//! The relay and the Pubky grant are Pubky's transport, so they are the host's, through its
//! Pubky client.
//!
//! 1. **Review.** Call [`Signer::review`] with the app request and the auth request parsed from
//!    the app's `pubkyauth://` URL, and show the user the App ID, the scopes, the Dispatch
//!    permissions, the capabilities and each grant path with what it is for (Dispatch spec
//!    12.1 step 1). A refusal ends the approval.
//! 2. **Declines.** The user may decline any of [`AppReview::grant_paths`], the paths the app
//!    asks for beside its own record and backup folder: those a protocol added, and those the
//!    app asks for itself, which have no [`AskedPath::purpose`]. No approval needs a decline:
//!    a host may offer the request as a whole. [`AppReview::decline`] takes the
//!    whole set the user declines and says at once whether the protocols allow it, with the
//!    rule's reason when they don't, such as two paths that go only together. The
//!    certificate, its scopes and keys are the same whatever is declined (Dispatch spec 3.4).
//!    For a request that renews a listed app ([`AppReview::renews`]), a decline only keeps
//!    the path out of this request's grant: a grant an earlier approval made still covers
//!    what it covered, until it expires or the app is revoked, so don't tell the user the
//!    path was taken away.
//! 3. **Approve.** On the user's yes, call [`Signer::approve`]. When it fails, the approval may
//!    still finish: call [`Signer::resume`] later, then [`Signer::approved`]. `approve` takes
//!    the review. Save the original requests and [`AppReview::consent`] on this device.
//!    While `approved` gives `None` and [`Signer::holds_claim`] is true, the claim is held
//!    back: keep the saved approval and resume later. If a successful resume leaves no claim
//!    held, and the host recorded neither a delivery nor a grant attempt for the request, use
//!    [`ApprovalConsent::apply_to`] on a fresh review before approving. On [`Refusal::ApprovalChanged`], obtain new user consent.
//!    If the claim was already issued, deliver that claim and its original capabilities.
//! 4. **Deliver the claim.** Once [`Signer::approve`] or [`Signer::approved`] returns an
//!    [`ApprovedRequest`], deliver its `claim` bytes, exactly as given, to the auth request's
//!    relay as the companion claim under `x-pubky-dispatch-claim=pubky-dispatch.v1.approval`:
//!    encrypted with the auth secret to the claim's relay channel, as the companion claims
//!    spec says. They are already signed by the identity key. Do not sign them again.
//!    For inbox delivery (Dispatch wire 3.10.1), keep the sealed bytes. Before retrying,
//!    resume the signer, then call [`Signer::approved`] with the saved request hash.
//!    Repost those bytes only if consent is still valid and the
//!    signer still releases the same claim and capabilities. While it withholds a claim it
//!    still holds ([`Signer::holds_claim`]) and the host recorded that no POST for the
//!    request was ever started, keep the bytes and the consent and wait for that release;
//!    otherwise discard them and abandon the request (Dispatch wire 3.10.1). Deliver the claim by itself: a
//!    companion-claims helper that also approves the grant approves the auth request's own
//!    capabilities, the declined paths included. The grant is approved separately, at the
//!    next step.
//! 5. **Approve the grant.** Only after the relay accepted the claim, approve the Pubky grant
//!    of the auth request for exactly [`ApprovedRequest::caps`]: the capabilities the auth
//!    request asks for, less the paths the user declined. That can be fewer than the
//!    `pubkyauth://` URL names, so approve it with the Pubky SDK's
//!    `PubkySigner::approve_auth_with_capabilities`, never with `approve_auth`, which grants
//!    what the URL asks for, nor with a helper that delivers the claim and grants together.
//!    Pass it `ApprovedRequest::caps` parsed with `str::parse` into `pubky::Capabilities`,
//!    which keeps their order. `Capabilities::builder().finish()` would normalize them.
//!    Record the attempt durably before sending. If the outcome is uncertain, check
//!    with the app. Never repeat an uncertain grant automatically.
//! 6. **Report.** Save confirmed success before calling [`Signer::claim_delivered`]. After
//!    a restart with success recorded, finish only that notification and local cleanup.
//!
//! The host never:
//!
//! - approves the grant, or delivers anything, before [`Signer::approved`] returns the claim:
//!   until then the Dispatch hasn't taken the version that lists the app;
//! - approves the grant before the claim is on the relay (the companion claims spec's order);
//! - grants capabilities other than [`ApprovedRequest::caps`], such as the auth request's own,
//!   which still name the paths the user declined, and above all one that covers
//!   `identity.json` or the signer's backup (Dispatch spec 3.4);
//! - delivers a claim [`Signer::approved`] doesn't return, such as the one of an approval whose
//!   delivery the Dispatch refused;
//! - logs the claim, the auth URL or its secret.
//!
//! The app learns which paths it holds from its Pubky session, which lists the capabilities
//! the Homeserver granted it (`PubkySession::info().capabilities()` in the Pubky SDK): a path
//! it asked for and lacks was declined (Dispatch wire 3.10). To ask for it again, the app sends
//! a new auth request naming it, which renews its certificate (Dispatch wire 3.9 step 5) and
//! can be declined again. A path a later request leaves out isn't declined: that grant covers
//! only what the request names (Dispatch spec 3.4).

use pubky_dispatch_core::records::{
    AppCert, AppCertBody, AppRequest, AppRequestStep, Approval, ApprovalClaim, Approve,
    AuthRequest, ListedApp, PathAccess, SignerView, check_app_request,
};
use pubky_dispatch_core::scopes::Permission;
use pubky_dispatch_core::sig::SignedDoc;

use super::Signer;
use super::renewal::{Answering, CertChange, clock_agrees};
use crate::error::{Refusal, Result, SignerError};
use crate::protocol::Protocols;
use crate::state::PendingClaim;

/// A path an app asks for beside its own record and backup folder, which the user may decline
/// (Dispatch spec 3.4, Dispatch wire 3.9 step 3). Show it as it is, with its access.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AskedPath {
    /// The path: a folder and everything in it when it ends in `/`, one file otherwise.
    pub path: String,
    /// What the app may do there.
    pub access: PathAccess,
    /// What the path is for, in the words of the protocol that added it. `None` for a path the
    /// app asks for itself: no protocol says what it is for, and the user is told so.
    pub purpose: Option<String>,
}

/// An app request, checked, with what the user is shown before approving it (Dispatch spec
/// 12.1 step 1, Dispatch wire 3.9).
///
/// The public fields are for display. The review keeps its own copy of what it showed, so a
/// host may sort or translate them for the user: [`AppReview::consent`] and
/// [`Signer::approve`] use that copy, and only [`AppReview::decline`] changes the outcome.
#[derive(Clone)]
pub struct AppReview {
    /// The App ID, derived from the request's signing key.
    pub app_id: [u8; 16],
    /// The scopes asked for.
    pub scopes: Vec<String>,
    /// The Dispatch permissions the certificate will carry, from the registered protocols'
    /// tables (Dispatch spec 3.2).
    pub permissions: Vec<Permission>,
    /// The scopes that have Shared Data Keys, which the approval's key bundle carries.
    pub keyed: Vec<String>,
    /// The Pubky capabilities the auth request asks for, exactly as it carries them, to show
    /// the user. Never the capabilities to grant: those are [`ApprovedRequest::caps`], which
    /// leave out the paths the user declined.
    pub asked_caps: String,
    /// Every path the app asks for beside its own record and backup folder, in the order it
    /// names them: the ones the user may decline ([`AppReview::decline`]).
    pub grant_paths: Vec<AskedPath>,
    /// The App ID is listed already, with exactly the keys this request names: approving it
    /// renews the app's certificate with the scopes asked for (Dispatch wire 3.9 step 5, 3.8).
    pub renews: bool,
    /// What the review showed, as [`Signer::review`] made it, with no declines.
    shown: ApprovalConsent,
    pub(super) request: AppRequest,
    auth: AuthRequest,
    protocols: Protocols,
    /// The sign-in link it was read from, for [`Signer::approve_link`].
    #[cfg(all(feature = "approval-inbox", not(target_arch = "wasm32")))]
    pub(super) link: Option<zeroize::Zeroizing<String>>,
}

/// The reviewed terms and selected paths that the host saves after user confirmation.
/// Keep this in device-bound storage with the original requests until delivery (Dispatch spec 12.1).
/// It binds the signer's identity, the request, and every term the review showed. A renewal's
/// consent also names the listed certificate it renews, so the same choice cannot authorize a
/// second renewal after the first completes; a first approval's names none, written as `null`.
/// A stored consent that no longer reads, one without that member included, is discarded, and
/// the host shows a fresh review.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApprovalConsent {
    pub(super) identity: [u8; 32],
    request: [u8; 32],
    app_id: [u8; 16],
    scopes: Vec<String>,
    permissions: Vec<String>,
    keyed: Vec<String>,
    asked_caps: String,
    grant_paths: Vec<AskedPath>,
    renews: bool,
    // Always written, `null` for a first approval, and required when read, so the consent
    // reads back in any format and one without it is refused.
    #[serde(deserialize_with = "required_listed_cert")]
    listed_cert: Option<[u8; 32]>,
    declined: Vec<String>,
}

/// Read `listed_cert` as a member that must be present: unlike a plain `Option`, one left out
/// is an error, not `None`.
fn required_listed_cert<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<[u8; 32]>, D::Error> {
    <Option<[u8; 32]> as serde::Deserialize>::deserialize(deserializer)
}

impl ApprovalConsent {
    /// Apply the saved choice to a fresh review before signing.
    ///
    /// # Errors
    ///
    /// [`Refusal::ApprovalChanged`] when the selected paths no longer pass the protocol's
    /// rules or any of the terms shown to the user changed. Show a fresh review in that case.
    pub fn apply_to(&self, mut review: AppReview) -> Result<AppReview> {
        let declined: Vec<_> = self.declined.iter().map(String::as_str).collect();
        review
            .decline(&declined)
            .map_err(|_| Refusal::ApprovalChanged)?;
        if review.consent() != *self {
            return Err(Refusal::ApprovalChanged.into());
        }
        Ok(review)
    }
}

impl std::fmt::Debug for AppReview {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppReview")
            .field(
                "app_id",
                &pubky_dispatch_core::enc::zbase32_encode(&self.app_id),
            )
            .field("scopes", &self.scopes)
            .field("permissions", &self.permissions)
            .field("asked_caps", &self.asked_caps)
            .field("declined", &self.shown.declined)
            .finish_non_exhaustive()
    }
}

impl AppReview {
    /// The document hash of the app request.
    pub fn request_hash(&self) -> [u8; 32] {
        self.request.hash()
    }

    /// The app request itself, when it asks for a hand-over: the app is to be the identity's new
    /// signer, and [`Signer::hand_over_to`] takes this request once the app is current, on the
    /// user's confirmation of the hand-over, which is no part of the app's approval (Dispatch
    /// spec 12.8). `None` for any other app's.
    pub fn hand_over_request(&self) -> Option<&SignedDoc> {
        let asks = self.request.body().handover_key.is_some();
        asks.then(|| self.request.signed())
    }

    /// Capture the exact terms the review showed and the paths the user declined, for this
    /// request. Edits a host makes to the public fields for display don't change it.
    #[must_use]
    pub fn consent(&self) -> ApprovalConsent {
        self.shown.clone()
    }

    /// Set the paths the user declines to `paths`, in place of any set before, checked at
    /// once (Dispatch spec 3.4, Dispatch wire 3.9): each must be one of
    /// [`AppReview::grant_paths`], and those left that a protocol added must pass its rule on
    /// its grant paths. An empty set declines none. On a refusal the set stays as it was, so a
    /// host can try a set to learn whether it is allowed. [`Signer::approve`] grants the
    /// capabilities asked for less these paths, and issues the certificate as asked.
    ///
    /// At a request that renews the app ([`AppReview::renews`]), a decline keeps the path
    /// out of this request's grant only: a grant an earlier approval made stands until it
    /// expires or the app is revoked, so a decline takes nothing away.
    ///
    /// # Errors
    ///
    /// [`Refusal::NotDeclinable`] for a path that isn't one of `grant_paths`, the app's record
    /// and backup paths included; [`Refusal::ProtocolRule`] with the protocol's reason when
    /// the paths left break its rule.
    pub fn decline(&mut self, paths: &[&str]) -> Result<()> {
        let mut declined: Vec<String> = Vec::new();
        for path in paths {
            if !self.shown.grant_paths.iter().any(|p| p.path == *path) {
                return Err(Refusal::NotDeclinable {
                    path: (*path).to_owned(),
                }
                .into());
            }
            if !declined.iter().any(|d| d == path) {
                declined.push((*path).to_owned());
            }
        }
        let left: Vec<&str> = added_paths(&self.shown.grant_paths)
            .filter(|path| !declined.iter().any(|d| d == path))
            .collect();
        let body = self.request.body();
        self.protocols
            .check_grant_paths(&body.app_id, &body.scopes, &left)?;
        self.shown.declined = declined;
        Ok(())
    }

    /// The paths the user declines, in the order they were given.
    pub fn declined(&self) -> &[String] {
        &self.shown.declined
    }

    /// The capabilities to grant: those asked for, in their order, less the declined paths.
    pub(super) fn granted_caps(&self) -> String {
        self.shown
            .asked_caps
            .split(',')
            .filter(|cap| {
                let path = cap.rsplit_once(':').map_or(*cap, |(path, _)| path);
                !self.shown.declined.iter().any(|d| d == path)
            })
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// Those of `paths` that a protocol added, which its own rule judges. A path the app asks for
/// itself has no rule beside the Dispatch's.
fn added_paths(paths: &[AskedPath]) -> impl Iterator<Item = &str> {
    paths
        .iter()
        .filter(|path| path.purpose.is_some())
        .map(|path| path.path.as_str())
}

/// An approval ready for the host to send: the companion claim to deliver to the auth
/// request's relay, then the Pubky grant to approve for `caps` (Dispatch wire 3.10).
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovedRequest {
    /// The document hash of the app request it answers.
    pub request: [u8; 32],
    /// The approved app.
    pub app_id: [u8; 16],
    /// The capabilities to approve the Pubky grant for, and the only ones: those the auth
    /// request asks for, in its order, less the paths the user declined
    /// ([`AppReview::decline`]). They can be fewer than the auth request's own, so the host
    /// never grants those (see the module's host steps).
    pub caps: String,
    /// The companion claim's plaintext: the approval's JSON bytes, then the identity key's
    /// 64-byte signature, under the claim identifiers `x-pubky-dispatch-claim` and
    /// `pubky-dispatch.v1.approval`. The host encrypts it to the relay as the companion claims
    /// spec says; it holds no key a reader of the relay could use.
    pub claim: Vec<u8>,
}

impl std::fmt::Debug for ApprovedRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovedRequest")
            .field(
                "app_id",
                &pubky_dispatch_core::enc::zbase32_encode(&self.app_id),
            )
            .field("caps", &self.caps)
            .field("claim_bytes", &self.claim.len())
            .finish_non_exhaustive()
    }
}

impl Signer {
    /// Check an app request and the auth request it travels with, in the order of Dispatch wire
    /// 3.9: the request verifies, its scopes follow the scope rule and are owned by registered
    /// protocols, whose own rules they pass (step 1); it binds the auth request (step 2); the
    /// capabilities name the app's record and only paths an app may ask for, and those a
    /// protocol added pass its rule on them (step 3); the App ID was never revoked or removed (step 4), isn't listed, or is listed with
    /// exactly the keys the request names, which makes it a renewal ([`AppReview::renews`],
    /// step 5), a new App ID fits the app limit (step 6), and no scope only one app at a time
    /// may hold is another listed app's (step 7). The review declines none of the paths asked
    /// for.
    ///
    /// The protocols' rule on their paths is judged after step 6, and step 7 last: a request
    /// refused with [`Refusal::ScopeTaken`] passed every other check here.
    ///
    /// Step 7 judges the certificates this signer holds: where it doesn't hold the one listed
    /// for another app, as after a recovery with the identity key alone, it doesn't refuse a
    /// scope that app may hold.
    ///
    /// # Errors
    ///
    /// [`Refusal::Scopes`], [`Refusal::UnknownScopes`] or [`Refusal::ProtocolRule`] for the
    /// scopes, and [`Refusal::ProtocolRule`] for grant paths a protocol's rule refuses;
    /// [`Refusal::AppRequest`] with the step that failed, a listed App ID with other
    /// keys included; [`Refusal::WrittenByLaterVersion`] for a renewal of an app whose
    /// certificate names a Dispatch permission this version doesn't know;
    /// [`Refusal::ScopeTaken`] with the app that holds the scope;
    /// [`Refusal::NotSetUp`] before the first version.
    pub fn review(&self, request: &SignedDoc, auth: &AuthRequest) -> Result<AppReview> {
        let identity = self.state.identity;
        let verified = AppRequest::verify(request).map_err(|error| Refusal::AppRequest {
            step: AppRequestStep::Request,
            reason: error.to_string(),
        })?;
        let body = verified.body();
        let terms = self.env.protocols.terms(&body.scopes)?;
        let added = self.env.protocols.grant_paths(&body.app_id, &body.scopes)?;
        let doc = self.state.newest_doc()?.ok_or(Refusal::NotSetUp)?;
        let listed = self
            .state
            .certs
            .iter()
            .map(|cert| AppCert::verify(cert, &identity).map_err(SignerError::StoredData))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let knows = |scope: &str| self.env.protocols.knows_scope(scope);
        // A removal held apart from the tombstones is never approved again either (Dispatch
        // spec 12.2).
        let revoked: Vec<[u8; 16]> = self.state.revoked().copied().collect();
        let view = SignerView {
            revoked: &revoked,
            identity: &doc,
            listed: &listed,
            app_limit: self.service()?.limits.app_limit,
            knows_scope: &knows,
        };
        let (request, approve, paths) =
            check_app_request(request, auth, &view).map_err(|refused| Refusal::AppRequest {
                step: refused.step,
                reason: refused.error.to_string(),
            })?;
        let body = request.body();
        // A renewal builds on the certificate the app holds, so one this version doesn't read
        // whole is refused before the user is asked (Dispatch spec 12.8).
        if let Some(held) = doc
            .listed_cert(&body.app_id)
            .and_then(|hash| listed.iter().find(|cert| cert.hash() == hash))
        {
            super::renewal::check_renewable(held)?;
        }
        // A protocol adds its paths for reading and writing: one asked for read only is the
        // app's own choice (Dispatch wire 3.9 step 3).
        let grant_paths: Vec<AskedPath> = paths
            .into_iter()
            .map(|(path, access)| AskedPath {
                purpose: added
                    .iter()
                    .find(|p| p.path == path && access == PathAccess::ReadWrite)
                    .map(|p| p.purpose.clone()),
                path,
                access,
            })
            .collect();
        let protocols = self.env.protocols.clone();
        let asked: Vec<&str> = added_paths(&grant_paths).collect();
        protocols.check_grant_paths(&body.app_id, &body.scopes, &asked)?;
        // Last, so no app is named as holding a scope for a request refused anyway: removing
        // that app is for good (Dispatch wire 3.9 step 7).
        protocols.check_one_app(&doc, &listed, &body.app_id, &body.scopes)?;
        let renews = approve == Approve::Renew;
        let shown = ApprovalConsent {
            identity,
            request: request.hash(),
            app_id: body.app_id,
            scopes: body.scopes.clone(),
            permissions: terms.permissions.iter().map(ToString::to_string).collect(),
            keyed: terms.keyed.clone(),
            asked_caps: body.caps.clone(),
            grant_paths: grant_paths.clone(),
            renews,
            listed_cert: doc.listed_cert(&body.app_id),
            declined: Vec::new(),
        };
        Ok(AppReview {
            app_id: body.app_id,
            scopes: body.scopes.clone(),
            permissions: terms.permissions,
            keyed: terms.keyed,
            asked_caps: body.caps.clone(),
            grant_paths,
            renews,
            shown,
            request: request.clone(),
            auth: auth.clone(),
            protocols,
            #[cfg(all(feature = "approval-inbox", not(target_arch = "wasm32")))]
            link: None,
        })
    }

    /// Approve a reviewed app request the user accepted (Dispatch spec 12.1 step 1): sign its
    /// certificate, the next `identity.json` listing it, the approval and its companion claim,
    /// commit them, then deliver and publish the version. Returns the claim for the host to
    /// send, once the Dispatch has taken the version, with the capabilities to grant:
    /// [`ApprovedRequest::caps`], the ones asked for less the paths the user declined. The
    /// host grants those and no others, never [`AppReview::asked_caps`] or the auth request's.
    /// The [host approval checklist](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#32-approve-an-app)
    /// covers confirmation, preserving the user's choice across restart, and claim delivery.
    ///
    /// The request and consent are checked again against the current records and protocol
    /// tables. Changed terms require a fresh user confirmation, and of two apps reviewed for a
    /// scope only one may hold, the second approved is refused ([`Refusal::ScopeTaken`]). A request
    /// that renews ([`AppReview::renews`]) is a renewal with the scopes asked for and the
    /// default lifetime, as [`Signer::renew`] makes it (Dispatch wire 3.8): `cert.put` and the
    /// full key bundle at the Dispatch, then the renewing version. The approval answering it
    /// holds the renewed certificate and that version, and its claim is released the same way.
    ///
    /// # Errors
    ///
    /// [`Refusal::ApprovalChanged`] if the current terms differ from the user's review.
    /// Otherwise as [`Signer::review`] and [`Signer::resume`]; for a renewal, as [`Signer::renew`]
    /// too: [`Refusal::NotJoined`] for an app that hasn't delivered its record yet, whose
    /// certificate the Dispatch can't renew (Dispatch wire 6.2). When the delivery didn't finish, the
    /// claim stays held: [`Signer::approved`] gives it once a later [`Signer::resume`] has
    /// delivered the version.
    pub async fn approve(&mut self, review: AppReview) -> Result<ApprovedRequest> {
        let read = self.ready_and_read().await?;
        // An approval issued and released already is answered with its own claim, which the
        // user confirmed: approving it again signs nothing (Dispatch spec 12.1).
        if let Some(issued) = self.approved(&review.request.hash())? {
            return Ok(issued);
        }
        let current = self.review(review.request.signed(), &review.auth)?;
        let review = review.consent().apply_to(current)?;
        let caps = review.granted_caps();
        if review.renews {
            let change = CertChange {
                scopes: Some(review.scopes.clone()),
                expires_at: None,
            };
            let answering = Answering {
                request: &review.request,
                auth: &review.auth,
                caps: &caps,
            };
            // The user approved it: the count of untaken automatic renewals starts again.
            self.renew_listed(
                review.app_id,
                change,
                Some(&answering),
                super::renewal::RenewedBy::User,
            )
            .await?;
            return self.claim_of(&review.request.hash());
        }
        let identity = self.state.identity;
        let body = review.request.body();
        let now = self.env.clock.now_ms();
        // The certificate is stamped with the device clock: it must agree with the Dispatch's
        // time, from the read that checked its copy, against the device clock when that
        // answer came, not after the backup and Homeserver reads since (Dispatch spec 10.1).
        let read = match read {
            Some(read) => read,
            None => self.dispatch_at_mark().await?,
        };
        clock_agrees(read.device_ms, read.answer.server_time)?;
        let staged = read.answer.recovery.is_some_and(|r| r.admission_staged);
        let expires = now.saturating_add(self.state.cert_lifetime_ms);
        let protocols = self.env.protocols.clone();
        let has_keys = |scope: &str| protocols.has_keys(scope);
        let key = self.signing_key()?;
        let cert = AppCert::issue(
            &key,
            AppCertBody::new(
                identity,
                body.signing_key,
                body.bundle_key,
                body.scopes.clone(),
                &review.permissions,
                now,
                expires,
            ),
        )?;
        let listed = ListedApp {
            app_id: cert.app_id(),
            cert: cert.hash(),
        };
        let (doc, flow) = self.next_version(&key, |next| next.apps.push(listed))?;
        let approval =
            Approval::issue(&key, &review.request, cert.clone(), doc.clone(), &has_keys)?;
        let claim = ApprovalClaim::sign(&key, &review.auth, &approval)?;
        drop(key);
        let pending = PendingClaim {
            request: review.request.hash(),
            app_id: cert.app_id(),
            cert: cert.hash(),
            caps,
            plaintext: claim.plaintext(),
        };
        let mut state = self.state.clone();
        state.signed_through = doc.version();
        state.certs.push(cert.signed().clone());
        state.claims.retain(|held| held.request != pending.request);
        state.claims.push(pending);
        // After a provider loss, senders wait for an app that kept the lost lists to upload them,
        // and it may be gone for good. This one never had them, so it uploads none, and manages
        // the lists from now on (Dispatch spec 12.6 step 2).
        state.admission_owed |= staged && cert.has_permission(Permission::ListsManage);
        self.commit(state, Some(flow)).await?;
        self.resume().await?;
        self.claim_of(&review.request.hash())
    }

    /// The claim of `request` once released, or why it is held.
    fn claim_of(&self, request: &[u8; 32]) -> Result<ApprovedRequest> {
        match self.approved(request)? {
            Some(approved) => Ok(approved),
            None => Err(Refusal::ClaimHeld {
                alert: self
                    .state
                    .alerts
                    .iter()
                    .rev()
                    .find(|alert| alert.is_signing_alarm())
                    .cloned(),
            }
            .into()),
        }
    }

    /// The claim of an approval whose version the Dispatch has taken and the Homeserver
    /// publishes, until the host reports it delivered ([`Signer::claim_delivered`]): the
    /// version is delivered, published, then answered (Dispatch wire 3.9).
    ///
    /// `None` for a request this signer holds no claim for, or whose version isn't the newest
    /// published one listing its certificate; also after a rollback or an equivocation until
    /// a delivery to the Dispatch has succeeded again, since the Dispatch may not hold that
    /// version ([`Signer::clear_alert`]). The records hold a claim only while they can still
    /// release it: once they cut the app off, a revocation asked for included, once another
    /// install is the signer, or once they are behind a newer version of this install's own,
    /// the claim is dropped, even while the newest version still lists the app, and only a
    /// restore or a recovery, which holds no claim, ends the last two.
    /// [`Signer::holds_claim`] tells a held-back claim from none.
    ///
    /// # Errors
    ///
    /// [`SignerError::StoredData`] when the stored newest document no longer verifies.
    pub fn approved(&self, request: &[u8; 32]) -> Result<Option<ApprovedRequest>> {
        self.check_owned_state()?;
        let Some(held) = self.state.held_claim(request) else {
            return Ok(None);
        };
        if self.state.dispatch_unconfirmed {
            return Ok(None);
        }
        let published = self.state.newest.as_ref().is_some_and(|n| n.published);
        let delivered = published
            && self
                .state
                .newest_doc()?
                .is_some_and(|doc| doc.listed_cert(&held.app_id) == Some(held.cert));
        Ok(delivered.then(|| ApprovedRequest {
            request: held.request,
            app_id: held.app_id,
            caps: held.caps.clone(),
            claim: held.plaintext.clone(),
        }))
    }

    /// Whether the records hold a signed claim for `request`, released or not: true from the
    /// approval's commit until the host reports it delivered ([`Signer::claim_delivered`]),
    /// the records cut the app off, another install is the signer, the records are behind a
    /// newer version of this install's own, or they no longer hold the certificate it names,
    /// as after a later renewal, a delivery that wasn't taken or a restore. An approval by a
    /// sign-in link that the signer saves takes its claim with it when it ends. The records hold
    /// a claim only while they can still release it, so this is never true of one that will
    /// never be released (Dispatch wire 3.10.1).
    ///
    /// [`Signer::approved`] answers `None` both for a request with no claim and for one whose
    /// claim is held back; this tells them apart. A host resuming an approval waits for the
    /// release while this is true. It keeps a saved sealed claim and the consent only if it
    /// recorded that no POST for the request was ever started, and posts the saved claim once
    /// the signer releases exactly the same claim and capabilities again, while that consent
    /// still stands; otherwise it discards them and abandons the request (Dispatch wire
    /// 3.10.1). When it is false, these records hold no claim for the
    /// request. The host then approves it again, with the consent it saved, only while that
    /// consent still stands, the app isn't cut off, and the host recorded neither a delivery
    /// nor a grant attempt for the request; otherwise it starts from a new request or stops.
    ///
    /// # Errors
    ///
    /// The store's error when this install no longer owns the store or the outcome of its last
    /// commit is unknown.
    pub fn holds_claim(&self, request: &[u8; 32]) -> Result<bool> {
        self.check_owned_state()?;
        Ok(self.state.held_claim(request).is_some())
    }

    /// The certificates the signer issued and keeps, verified: those of the newest version's
    /// apps and `renewed` entries, and that of an app it approved whose version isn't
    /// delivered yet.
    ///
    /// # Errors
    ///
    /// [`SignerError::StoredData`] when a stored certificate no longer verifies.
    pub fn certificates(&self) -> Result<Vec<AppCert>> {
        let identity = self.state.identity;
        self.state
            .certs
            .iter()
            .map(|cert| AppCert::verify(cert, &identity).map_err(SignerError::StoredData))
            .collect::<std::result::Result<Vec<_>, _>>()
    }

    /// The host delivered the claim of `request` and approved its grant: the signer drops
    /// the claim.
    ///
    /// # Errors
    ///
    /// The store's error.
    pub async fn claim_delivered(&mut self, request: &[u8; 32]) -> Result<()> {
        self.refresh().await?;
        if !self.state.claims.iter().any(|c| &c.request == request) {
            return Ok(());
        }
        let mut state = self.state.clone();
        state.claims.retain(|held| &held.request != request);
        self.commit(state, self.flow.clone()).await
    }
}
