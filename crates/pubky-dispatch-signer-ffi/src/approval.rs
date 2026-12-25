//! Approving an app (Dispatch spec 3.2, 3.4, 12.1; Dispatch wire 3.9, 3.10).
//!
//! [`Signer::review`] checks an app request and returns a [`ReviewedApp`] handle for the host
//! to show the user, update declined grant paths, capture or reapply saved consent, and
//! approve. The auth request's 32-byte secret crosses [`Signer::review`] as a bytes argument
//! and is wiped after use; it never crosses in a record or enum.
//!
//! See the [signer host guide](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md),
//! section 3.2.

use crate::signer::SignerRef;
use crate::{Signer, SignerFfiError};
use pubky_dispatch_core::records::{AuthRequest, PathAccess};
use pubky_dispatch_core::scopes::permission_names;
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{AppReview, ApprovalConsent, ApprovedRequest, AskedPath};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use zeroize::{Zeroize, Zeroizing};

/// A signed document in its carrying form (Dispatch wire 2.2): exact base64url body and
/// signature texts, never re-serialized.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct SignedDocView {
    /// The exact JSON bytes of the body, base64url (Dispatch wire 2.2).
    pub body: String,
    /// The 64-byte signature, base64url (Dispatch wire 2.2).
    pub sig: String,
}

impl fmt::Debug for SignedDocView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignedDocView(..)")
    }
}

impl From<SignedDocView> for SignedDoc {
    fn from(doc: SignedDocView) -> Self {
        Self {
            body: doc.body,
            sig: doc.sig,
        }
    }
}

impl From<SignedDoc> for SignedDocView {
    fn from(doc: SignedDoc) -> Self {
        Self {
            body: doc.body,
            sig: doc.sig,
        }
    }
}

/// The non-secret fields of the Pubky auth request an app request travels with (Dispatch wire
/// 3.9). The auth request's 32-byte secret never enters this record: it crosses
/// [`Signer::review`] as a separate bytes argument and is wiped after use.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AuthRequestInfo {
    /// The client ID (`cid`, Dispatch wire 3.9).
    pub client_id: String,
    /// The 32-byte client key (`cpk`), which the Pubky grant is bound to (Dispatch wire 3.9).
    pub client_key: Vec<u8>,
    /// The capabilities, exactly as the auth request carries them (Dispatch wire 3.9).
    pub caps: String,
}

impl fmt::Debug for AuthRequestInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthRequestInfo(..)")
    }
}

/// What an app may do at a path of its grant (Dispatch spec 3.4, Dispatch wire 3.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum PathAccessKind {
    /// Read only (Dispatch wire 3.9).
    Read,
    /// Read and write (Dispatch wire 3.9).
    ReadWrite,
}

impl From<PathAccess> for PathAccessKind {
    fn from(access: PathAccess) -> Self {
        match access {
            PathAccess::Read => Self::Read,
            PathAccess::ReadWrite => Self::ReadWrite,
        }
    }
}

/// One Homeserver path an app asks for beside its own record and backup folder, for the host
/// to show the user (Dispatch spec 3.4, Dispatch wire 3.9).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct GrantPathView {
    /// The path: a folder and everything in it when it ends in `/`, one file otherwise
    /// (Dispatch spec 3.4).
    pub path: String,
    /// What the app may do there (Dispatch spec 3.4).
    pub access: PathAccessKind,
    /// What the path is for, in the words of the protocol that added it. Absent for a path the
    /// app asks for itself: no protocol says what it is for, and the host says so (Dispatch
    /// spec 3.4).
    pub purpose: Option<String>,
}

impl fmt::Debug for GrantPathView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("GrantPathView(..)")
    }
}

impl From<AskedPath> for GrantPathView {
    fn from(asked: AskedPath) -> Self {
        Self {
            path: asked.path,
            access: asked.access.into(),
            purpose: asked.purpose,
        }
    }
}

/// What the user is shown before approving a checked app request (Dispatch spec 12.1 step 1,
/// Dispatch wire 3.9).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppReviewView {
    /// The 32-byte document hash of the app request (Dispatch wire 2.2, 3.9).
    pub request_hash: Vec<u8>,
    /// The 16-byte App ID, derived from the request's signing key (Dispatch wire 3.9).
    pub app_id: Vec<u8>,
    /// The scopes asked for (Dispatch wire 3.9).
    pub scopes: Vec<String>,
    /// The Dispatch permissions the certificate will carry, by name in fixed order (Dispatch
    /// spec 3.2, Dispatch wire 3.1).
    pub permissions: Vec<String>,
    /// The scopes that have Shared Data Keys, which the approval's key bundle carries (Dispatch
    /// spec 3.5).
    pub keyed: Vec<String>,
    /// The Pubky capabilities the auth request asks for, for display only: never the
    /// capabilities to grant, which are [`ApprovedRequestView::caps`] (Dispatch wire 3.9).
    pub asked_caps: String,
    /// Every path the app asks for beside its own record and backup folder, in the order it
    /// names them, which the user may decline via [`ReviewedApp::decline`] (Dispatch spec 3.4,
    /// Dispatch wire 3.9).
    pub grant_paths: Vec<GrantPathView>,
    /// True when the App ID is listed already with exactly the keys this request names:
    /// approving it renews the app's certificate with the scopes asked for (Dispatch wire 3.9
    /// step 5, 3.8).
    pub renews: bool,
    /// The paths currently declined, in the order they were given (Dispatch spec 3.4).
    pub declined: Vec<String>,
    /// The app request itself when it asks for a hand-over, as the identity's new signer
    /// (Dispatch spec 12.8, Dispatch wire 3.9), and none for any other app's.
    /// [`crate::Signer::hand_over_to`] takes it once the app is current, on the user's
    /// confirmation of the hand-over, which is no part of the app's approval.
    pub hand_over_request: Option<SignedDocView>,
}

impl fmt::Debug for AppReviewView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AppReviewView(..)")
    }
}

impl From<&AppReview> for AppReviewView {
    fn from(review: &AppReview) -> Self {
        Self {
            request_hash: review.request_hash().to_vec(),
            app_id: review.app_id.to_vec(),
            scopes: review.scopes.clone(),
            permissions: permission_names(&review.permissions),
            keyed: review.keyed.clone(),
            asked_caps: review.asked_caps.clone(),
            grant_paths: review
                .grant_paths
                .iter()
                .cloned()
                .map(GrantPathView::from)
                .collect(),
            renews: review.renews,
            declined: review.declined().to_vec(),
            hand_over_request: review.hand_over_request().cloned().map(SignedDocView::from),
        }
    }
}

/// An approval ready for the host to deliver: the companion claim for the auth request's
/// relay, then the Pubky grant to approve for `caps` (Dispatch wire 3.10).
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct ApprovedRequestView {
    /// The 32-byte document hash of the app request it answers (Dispatch wire 3.10).
    pub request: Vec<u8>,
    /// The 16-byte approved App ID (Dispatch wire 3.10).
    pub app_id: Vec<u8>,
    /// The exact capabilities to approve the Pubky grant for, and the only ones: those the auth
    /// request asks for, in its order, less the paths the user declined (Dispatch wire 3.10).
    pub caps: String,
    /// The companion claim's plaintext: the approval's JSON bytes followed by the identity
    /// key's 64-byte signature, under `x-pubky-dispatch-claim=pubky-dispatch.v1.approval`
    /// (Dispatch wire 3.10).
    pub claim: Vec<u8>,
}

impl fmt::Debug for ApprovedRequestView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApprovedRequestView(..)")
    }
}

impl From<ApprovedRequest> for ApprovedRequestView {
    fn from(approved: ApprovedRequest) -> Self {
        Self {
            request: approved.request.to_vec(),
            app_id: approved.app_id.to_vec(),
            caps: approved.caps,
            claim: approved.claim,
        }
    }
}

/// A checked app request held for the user's review, declines, consent capture and approval
/// (Dispatch spec 12.1 step 1, Dispatch wire 3.9).
///
/// The handle holds a weak reference to its signer and doesn't keep it open: once the signer
/// is shut down, or its last handle is gone, synchronous reads still work and [`Self::approve`]
/// is refused as on a closed signer. Once [`Self::approve`] starts on an open signer, this
/// handle's review is consumed and cannot be read or approved again.
#[derive(uniffi::Object)]
pub struct ReviewedApp {
    pub(crate) review: Arc<Mutex<Option<AppReview>>>,
    pub(crate) signer: SignerRef,
}

impl ReviewedApp {
    /// A handle on `review`, which `signer` made.
    pub(crate) fn new(review: AppReview, signer: &Signer) -> Arc<Self> {
        Arc::new(Self {
            review: Arc::new(Mutex::new(Some(review))),
            signer: signer.weak(),
        })
    }
}

/// The review `held`, consumed by the approval that starts.
pub(crate) fn take_review(held: &Mutex<Option<AppReview>>) -> Result<AppReview, SignerFfiError> {
    held.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .take()
        .ok_or_else(used_already)
}

impl fmt::Debug for ReviewedApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReviewedApp(..)")
    }
}

fn used_already() -> SignerFfiError {
    SignerFfiError::InvalidInput {
        reason: "the review was used already".into(),
    }
}

fn hash_32(bytes: &[u8], what: &str) -> Result<[u8; 32], SignerFfiError> {
    bytes.try_into().map_err(|_| SignerFfiError::InvalidInput {
        reason: format!("{what} must be 32 bytes"),
    })
}

fn take_secret(mut secret: Vec<u8>) -> Result<Zeroizing<[u8; 32]>, SignerFfiError> {
    let mut fixed = Zeroizing::new([0u8; 32]);
    let ok = if secret.len() == 32 {
        fixed.copy_from_slice(&secret);
        true
    } else {
        false
    };
    secret.zeroize();
    if ok {
        Ok(fixed)
    } else {
        Err(SignerFfiError::InvalidInput {
            reason: "an auth request secret must be 32 bytes".into(),
        })
    }
}

#[uniffi::export]
impl Signer {
    /// Check an app request and the Pubky auth request it travels with, in the order of
    /// Dispatch wire 3.9, and return a [`ReviewedApp`] handle for the user to inspect and
    /// confirm (Dispatch spec 12.1 step 1).
    ///
    /// `auth_secret` is the auth request's 32-byte secret; it crosses as bytes rather than in a
    /// record and is wiped after use, the one exception to the crate's rule for secrets (see
    /// the crate docs). A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn review(
        &self,
        request: SignedDocView,
        auth: AuthRequestInfo,
        auth_secret: Vec<u8>,
    ) -> Result<Arc<ReviewedApp>, SignerFfiError> {
        let secret = take_secret(auth_secret)?;
        let client_key = hash_32(&auth.client_key, "a client key")?;
        let doc: SignedDoc = request.into();
        let native_auth = AuthRequest {
            client_id: auth.client_id,
            client_key,
            caps: auth.caps,
            secret: *secret,
        };
        drop(secret);
        let review = self
            .call(move |signer| Box::pin(async move { Ok(signer.review(&doc, &native_auth)?) }))
            .await?;
        Ok(ReviewedApp::new(review, self))
    }

    /// The claim of an approval whose version the Dispatch has taken and the Homeserver
    /// publishes, until the host reports it delivered ([`Signer::claim_delivered`]): `None`
    /// for a request this signer holds no claim for, or whose version isn't the newest
    /// published one listing its certificate, or while another install is the signer or an
    /// alarm holds (Dispatch wire 3.9, 3.10).
    ///
    /// `request_hash` must be 32 bytes. A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn approved(
        &self,
        request_hash: Vec<u8>,
    ) -> Result<Option<ApprovedRequestView>, SignerFfiError> {
        let hash = hash_32(&request_hash, "a request hash")?;
        self.call(move |signer| {
            Box::pin(async move { Ok(signer.approved(&hash)?.map(ApprovedRequestView::from)) })
        })
        .await
    }

    /// Whether the signer holds a signed claim for `request_hash`, released or not: true from
    /// the approval until [`Signer::claim_delivered`], until the records cut the app off,
    /// another install is the signer or the records are behind, or until they no longer hold
    /// the certificate it names. The records hold a claim only while they can still release
    /// it (Dispatch wire 3.10.1).
    /// [`Signer::approved`] is `None` both for no claim and for a held-back one; a host
    /// resuming an approval waits for the release while this is true. It keeps a saved sealed
    /// claim and the consent only if it recorded that no POST for the request was ever
    /// started, and posts the saved claim once the signer releases exactly the same claim and
    /// capabilities again, while that consent still stands; otherwise it discards them and
    /// abandons the request. When it is false, these
    /// records hold no claim for the request. The host then approves it again, with the
    /// consent it saved, only while that consent still stands, the app isn't cut off, and the
    /// host recorded neither a delivery nor a grant attempt for the request; otherwise it
    /// starts from a new request or stops.
    ///
    /// `request_hash` must be 32 bytes. A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn holds_claim(&self, request_hash: Vec<u8>) -> Result<bool, SignerFfiError> {
        let hash = hash_32(&request_hash, "a request hash")?;
        self.call(move |signer| Box::pin(async move { Ok(signer.holds_claim(&hash)?) }))
            .await
    }

    /// The host delivered the claim of `request_hash` and approved its grant: the signer drops
    /// the claim (Dispatch spec 12.1). An already cleared claim succeeds.
    ///
    /// `request_hash` must be 32 bytes. A signer call, which waits its turn behind the call the
    /// signer is running: never awaited from inside a host callback of this signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn claim_delivered(&self, request_hash: Vec<u8>) -> Result<(), SignerFfiError> {
        let hash = hash_32(&request_hash, "a request hash")?;
        self.call(move |signer| {
            Box::pin(async move {
                signer.claim_delivered(&hash).await?;
                Ok(())
            })
        })
        .await
    }
}

#[uniffi::export]
impl ReviewedApp {
    /// What the review shows, including the paths currently declined (Dispatch spec 12.1 step
    /// 1, Dispatch wire 3.9). Synchronous: read from what this handle holds, on the caller's
    /// thread; it takes no turn and doesn't reach the signer.
    pub fn summary(&self) -> Result<AppReviewView, SignerFfiError> {
        let held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let review = held.as_ref().ok_or_else(used_already)?;
        Ok(AppReviewView::from(review))
    }

    /// The 32-byte document hash of the app request (Dispatch wire 2.2, 3.9). Synchronous: read
    /// from what this handle holds, on the caller's thread; it takes no turn and doesn't reach
    /// the signer.
    pub fn request_hash(&self) -> Result<Vec<u8>, SignerFfiError> {
        let held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let review = held.as_ref().ok_or_else(used_already)?;
        Ok(review.request_hash().to_vec())
    }

    /// The paths currently declined, in the order they were given (Dispatch spec 3.4).
    /// Synchronous: read from what this handle holds, on the caller's thread; it takes no turn
    /// and doesn't reach the signer.
    pub fn declined(&self) -> Result<Vec<String>, SignerFfiError> {
        let held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let review = held.as_ref().ok_or_else(used_already)?;
        Ok(review.declined().to_vec())
    }

    /// Set the paths the user declines to `paths`, in place of any set before, checked at once
    /// against `grant_paths` and each protocol's rule (Dispatch spec 3.4, Dispatch wire 3.9).
    /// An empty list declines none. On a refusal the previous selection stands. Synchronous:
    /// runs on what this handle holds, on the caller's thread; it takes no turn and doesn't
    /// reach the signer.
    pub fn decline(&self, paths: Vec<String>) -> Result<(), SignerFfiError> {
        let mut held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let review = held.as_mut().ok_or_else(used_already)?;
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        review.decline(&refs)?;
        Ok(())
    }

    /// Capture the exact terms the review showed and the paths currently declined, as opaque
    /// bytes to persist in the host's device-bound store before calling [`Self::approve`]
    /// (Dispatch spec 12.1). Synchronous: read from what this handle holds, on the caller's
    /// thread; it takes no turn and doesn't reach the signer.
    pub fn consent(&self) -> Result<Vec<u8>, SignerFfiError> {
        let held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let review = held.as_ref().ok_or_else(used_already)?;
        serde_json::to_vec(&review.consent()).map_err(|_| SignerFfiError::InvalidInput {
            reason: "consent could not be encoded".into(),
        })
    }

    /// Apply a saved consent (from [`Self::consent`]) to this fresh review before calling
    /// [`Self::approve`] (Dispatch spec 12.1). Returns `Refused { kind: ApprovalChanged, .. }`
    /// when any term shown to the user changed or the saved declines no longer pass the
    /// protocols' rules, and `InvalidInput` when the saved bytes no longer read (discard them
    /// and show a fresh review). On refusal this handle keeps its prior state. Synchronous:
    /// runs on what this handle holds, on the caller's thread; it takes no turn and doesn't
    /// reach the signer.
    pub fn apply_consent(&self, consent: Vec<u8>) -> Result<(), SignerFfiError> {
        let saved: ApprovalConsent =
            serde_json::from_slice(&consent).map_err(|_| SignerFfiError::InvalidInput {
                reason: "saved approval consent could not be read".into(),
            })?;
        let mut held = self.review.lock().unwrap_or_else(PoisonError::into_inner);
        let current = held.take().ok_or_else(used_already)?;
        let backup = current.clone();
        match saved.apply_to(current) {
            Ok(updated) => {
                *held = Some(updated);
                Ok(())
            }
            Err(error) => {
                *held = Some(backup);
                Err(error.into())
            }
        }
    }

    /// Approve this reviewed app request after the user confirmed it: sign the certificate,
    /// the next `identity.json` listing it, the approval and its companion claim, commit them,
    /// then deliver and publish the version (Dispatch spec 12.1 step 1, Dispatch wire 3.10).
    /// Returns the claim and the exact capabilities to grant ([`ApprovedRequestView::caps`]).
    ///
    /// Consumes this handle's review once the call enters its signer's turn; a second call on
    /// the same handle is refused as already used. A call of its signer, which waits its turn
    /// behind the call the signer is running: never awaited from inside a host callback of that
    /// signer
    /// ([signer host guide, 2.4](https://github.com/pubky/pubky-dispatch/blob/main/docs/signer-host-guide.md#24-the-homeserver-and-the-store)).
    pub async fn approve(&self) -> Result<ApprovedRequestView, SignerFfiError> {
        let held = Arc::clone(&self.review);
        self.signer
            .call(move |signer| {
                Box::pin(async move {
                    let review = take_review(&held)?;
                    Ok(signer.approve(review).await?.into())
                })
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_approval_debug_redacts_all_records() {
        let secret_marker = "secret-marker-never-shown";
        let doc = SignedDocView {
            body: secret_marker.into(),
            sig: secret_marker.into(),
        };
        let auth = AuthRequestInfo {
            client_id: secret_marker.into(),
            client_key: vec![0xaa; 32],
            caps: secret_marker.into(),
        };
        let grant = GrantPathView {
            path: secret_marker.into(),
            access: PathAccessKind::ReadWrite,
            purpose: Some(secret_marker.into()),
        };
        let review = AppReviewView {
            request_hash: vec![1; 32],
            app_id: vec![2; 16],
            scopes: vec![secret_marker.into()],
            permissions: vec!["claims.read".into()],
            keyed: vec![secret_marker.into()],
            asked_caps: secret_marker.into(),
            grant_paths: vec![grant.clone()],
            renews: false,
            declined: vec![secret_marker.into()],
            hand_over_request: None,
        };
        let approved = ApprovedRequestView {
            request: vec![1; 32],
            app_id: vec![2; 16],
            caps: secret_marker.into(),
            claim: secret_marker.as_bytes().to_vec(),
        };
        for shown in [
            format!("{doc:?}"),
            format!("{auth:?}"),
            format!("{grant:?}"),
            format!("{review:?}"),
            format!("{approved:?}"),
        ] {
            assert!(!shown.contains(secret_marker), "{shown}");
        }
    }

    #[test]
    fn test_approval_grant_path_crosses_with_its_access_and_purpose() {
        for (access, kind) in [
            (PathAccess::Read, PathAccessKind::Read),
            (PathAccess::ReadWrite, PathAccessKind::ReadWrite),
        ] {
            for purpose in [None, Some("sample data".to_owned())] {
                let view = GrantPathView::from(AskedPath {
                    path: "/pub/sample/".into(),
                    access,
                    purpose: purpose.clone(),
                });
                assert!(view.path == "/pub/sample/" && view.access == kind);
                assert_eq!(view.purpose, purpose);
            }
        }
    }

    #[test]
    fn test_approval_input_length_checks() {
        assert!(matches!(
            take_secret(vec![9; 31]),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert!(matches!(
            take_secret(vec![9; 33]),
            Err(SignerFfiError::InvalidInput { .. })
        ));
        assert_eq!(*take_secret(vec![7; 32]).unwrap(), [7; 32]);
        assert!(matches!(
            hash_32(&[1; 31], "a request hash"),
            Err(SignerFfiError::InvalidInput { .. })
        ));
    }

    #[cfg(feature = "test-fixtures")]
    mod scripted {
        use super::*;
        use crate::environment_fixtures::{SAMPLE_EXTRA_PATH, SAMPLE_PAIRED_PATH};
        use crate::test_host::MemoryHost;
        use crate::{
            AppRequestStepKind, FixtureService, HomeserverFailure, HostHomeserver, HostVault,
            RefusalKind, RefusalReason, SignerStatus, VaultAddOutcome, VaultFailure,
            fixture_sample_app_request, protocol,
        };
        use pubky_dispatch_core::records::app_record_path;
        use std::collections::BTreeMap;
        use std::sync::Mutex as StdMutex;

        const SEED: [u8; 32] = [
            0xa2, 0xd4, 0xf5, 0x03, 0x88, 0xab, 0xcd, 0xad, 0x48, 0x49, 0x9c, 0xb7, 0x79, 0x87,
            0xf5, 0xdc, 0xea, 0x0b, 0xa0, 0xb5, 0x62, 0x12, 0x48, 0xfc, 0xa2, 0x59, 0xac, 0x2f,
            0x80, 0x47, 0x87, 0x52,
        ];
        const ORIGIN: &str = "https://dispatch.example";

        struct Vault;

        impl HostVault for Vault {
            fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
                Ok(Some(SEED.to_vec()))
            }
            fn add(&self, _secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
                Ok(VaultAddOutcome::Stored)
            }
            fn delete(&self, _expected: Vec<u8>) -> Result<(), VaultFailure> {
                Ok(())
            }
        }

        #[derive(Clone, Default)]
        struct Home {
            files: Arc<StdMutex<BTreeMap<String, Vec<u8>>>>,
        }

        #[async_trait::async_trait]
        impl HostHomeserver for Home {
            async fn get(
                &self,
                path: String,
                limit: u64,
            ) -> Result<Option<Vec<u8>>, HomeserverFailure> {
                let files = self.files.lock().unwrap();
                let bytes = files.get(&path);
                if bytes.is_some_and(|bytes| bytes.len() as u64 > limit) {
                    return Err(HomeserverFailure::TooLarge { limit });
                }
                Ok(bytes.cloned())
            }
            async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
                self.files.lock().unwrap().insert(path, bytes);
                Ok(())
            }
            async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
                self.files.lock().unwrap().remove(&path);
                Ok(())
            }
        }

        async fn enrolled() -> (Arc<FixtureService>, Arc<Signer>) {
            protocol::sample().unwrap();
            let service = FixtureService::new(SEED.to_vec(), Box::new(Home::default())).unwrap();
            let signer = service
                .create_signer(
                    Box::new(Vault),
                    MemoryHost::default().boxed(),
                    ORIGIN.into(),
                )
                .await
                .unwrap();
            signer.resume().await.unwrap();
            assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
            (service, signer)
        }

        #[tokio::test]
        async fn test_approval_review_decline_consent_approve_and_claim_delivered() {
            let (_service, signer) = enrolled().await;
            let fixture = fixture_sample_app_request(true).unwrap();
            let record_path = app_record_path(
                fixture
                    .app_id
                    .as_slice()
                    .try_into()
                    .expect("16-byte app_id"),
            );

            // Wrong-length inputs refused before reaching the signer.
            assert!(matches!(
                signer
                    .review(fixture.request.clone(), fixture.auth.clone(), vec![0; 31])
                    .await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            let mut bad_auth = fixture.auth.clone();
            bad_auth.client_key = vec![0; 31];
            assert!(matches!(
                signer
                    .review(
                        fixture.request.clone(),
                        bad_auth,
                        fixture.auth_secret.clone()
                    )
                    .await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                signer.approved(vec![0; 31]).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                signer.holds_claim(vec![0; 31]).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                signer.claim_delivered(vec![0; 31]).await,
                Err(SignerFfiError::InvalidInput { .. })
            ));

            let review = signer
                .review(
                    fixture.request.clone(),
                    fixture.auth.clone(),
                    fixture.auth_secret.clone(),
                )
                .await
                .unwrap();
            assert_eq!(format!("{review:?}"), "ReviewedApp(..)");
            let summary = review.summary().unwrap();
            assert_eq!(summary.app_id, fixture.app_id);
            assert_eq!(summary.request_hash, review.request_hash().unwrap());
            assert_eq!(summary.scopes, ["sample-a:private-label", "sample-b"]);
            assert_eq!(summary.permissions, ["claims.read", "lists.read"]);
            assert_eq!(summary.keyed, ["sample-a:private-label"]);
            assert!(!summary.renews);
            assert!(summary.declined.is_empty());
            assert_eq!(summary.grant_paths.len(), 3);
            for path in &summary.grant_paths[..2] {
                assert_eq!(path.access, PathAccessKind::ReadWrite);
                assert!(path.purpose.is_some());
            }
            // The path the app asks for itself keeps its access, and has no purpose.
            let own = &summary.grant_paths[2];
            assert_eq!(own.path, "/pub/sample/own.json");
            assert_eq!(own.access, PathAccessKind::Read);
            assert_eq!(own.purpose, None);

            // Declining the app's own record path is refused (`NotDeclinable`), naming it.
            let Err(SignerFfiError::Refused {
                kind: RefusalKind::NotDeclinable,
                path: Some(refused),
                ..
            }) = review.decline(vec![record_path.clone()])
            else {
                panic!("expected the record path refused as not declinable")
            };
            assert_eq!(refused.path, record_path);
            assert!(review.declined().unwrap().is_empty());

            // Declining only `extra` while leaving `paired` breaks the protocol rule, whose
            // name and reason cross.
            let Err(SignerFfiError::Refused {
                kind: RefusalKind::ProtocolRule,
                reason: Some(reason),
                path: None,
                ..
            }) = review.decline(vec![SAMPLE_EXTRA_PATH.into()])
            else {
                panic!("expected the protocol's rule to refuse")
            };
            assert_eq!(
                reason,
                RefusalReason {
                    protocol: Some("sample".into()),
                    reason: "paired sample data requires extra sample data".into(),
                }
            );
            assert!(review.declined().unwrap().is_empty());

            // Declining `paired` alone is allowed.
            review.decline(vec![SAMPLE_PAIRED_PATH.into()]).unwrap();
            assert_eq!(review.declined().unwrap(), [SAMPLE_PAIRED_PATH]);

            // Consent round-trips onto a fresh review; unreadable bytes fail as InvalidInput;
            // mismatched terms fail as ApprovalChanged.
            let saved_consent = review.consent().unwrap();
            let fresh = signer
                .review(
                    fixture.request.clone(),
                    fixture.auth.clone(),
                    fixture.auth_secret.clone(),
                )
                .await
                .unwrap();
            assert!(matches!(
                fresh.apply_consent(b"not-json".to_vec()),
                Err(SignerFfiError::InvalidInput { .. })
            ));
            fresh.apply_consent(saved_consent.clone()).unwrap();
            assert_eq!(fresh.declined().unwrap(), [SAMPLE_PAIRED_PATH]);

            let other_fixture = fixture_sample_app_request(false).unwrap();
            let other_review = signer
                .review(
                    other_fixture.request.clone(),
                    other_fixture.auth.clone(),
                    other_fixture.auth_secret.clone(),
                )
                .await
                .unwrap();
            assert!(matches!(
                other_review.apply_consent(saved_consent),
                Err(SignerFfiError::Refused {
                    kind: RefusalKind::ApprovalChanged,
                    ..
                })
            ));
            // Prior state of `other_review` stays intact after `ApprovalChanged`.
            assert!(other_review.declined().unwrap().is_empty());

            // Approving returns exact granted caps (omitting declined path) and claim bytes.
            let approved = fresh.approve().await.unwrap();
            assert_eq!(approved.request, summary.request_hash);
            assert_eq!(approved.app_id, fixture.app_id);
            assert_eq!(
                approved.caps,
                format!("{record_path}:rw,{SAMPLE_EXTRA_PATH}:rw,/pub/sample/own.json:r")
            );
            assert!(!approved.caps.contains(SAMPLE_PAIRED_PATH));
            assert!(!approved.claim.is_empty());

            // A consumed review handle cannot be read or approved again.
            assert!(matches!(
                fresh.summary(),
                Err(SignerFfiError::InvalidInput { .. })
            ));
            assert!(matches!(
                fresh.approve().await,
                Err(SignerFfiError::InvalidInput { .. })
            ));

            // `approved(hash)` returns the issued claim until `claim_delivered(hash)`.
            let fetched = signer
                .approved(approved.request.clone())
                .await
                .unwrap()
                .expect("claim held");
            assert_eq!(fetched, approved);
            assert!(signer.holds_claim(approved.request.clone()).await.unwrap());
            signer
                .claim_delivered(approved.request.clone())
                .await
                .unwrap();
            assert_eq!(
                signer.approved(approved.request.clone()).await.unwrap(),
                None
            );
            assert!(!signer.holds_claim(approved.request.clone()).await.unwrap());
            // Repeated `claim_delivered` succeeds idempotently.
            signer
                .claim_delivered(approved.request.clone())
                .await
                .unwrap();

            // A second request for the same already-listed keys is a renewal (`renews: true`).
            let renewal = signer
                .review(
                    other_fixture.request,
                    other_fixture.auth,
                    other_fixture.auth_secret,
                )
                .await
                .unwrap();
            assert!(renewal.summary().unwrap().renews);
            signer.shutdown().await.unwrap();
        }

        // Another 32-byte secret than the one the request binds: refused at step 2 of
        // Dispatch wire 3.9, with the core's reason, and nothing of the secret in it.
        #[tokio::test]
        async fn test_approval_review_names_the_step_that_refused() {
            let (_service, signer) = enrolled().await;
            let fixture = fixture_sample_app_request(true).unwrap();
            let mut other = fixture.auth_secret.clone();
            other[0] ^= 1;
            let Err(error) = signer
                .review(fixture.request.clone(), fixture.auth.clone(), other)
                .await
            else {
                panic!("expected another secret refused")
            };
            let SignerFfiError::Refused {
                kind: RefusalKind::AppRequest,
                step: Some(AppRequestStepKind::AuthBinding),
                reason:
                    Some(RefusalReason {
                        protocol: None,
                        reason,
                    }),
                path: None,
                ..
            } = &error
            else {
                panic!("expected the auth binding step")
            };
            // The exact text, so no encoding of the secret can be in it.
            assert_eq!(
                reason,
                "invalid: Dispatch wire 3.9 step 2: the request doesn't bind the auth request"
            );
            assert_eq!(error.to_string(), "signer refusal: AppRequest");
            assert_eq!(format!("{error:?}"), "signer refusal: AppRequest");
            // The secret the request binds passes the same check.
            signer
                .review(fixture.request, fixture.auth, fixture.auth_secret)
                .await
                .unwrap();
        }

        #[tokio::test]
        async fn test_approval_reviewed_handle_does_not_keep_signer_open() {
            let (_service, signer) = enrolled().await;
            let fixture = fixture_sample_app_request(false).unwrap();
            let review = signer
                .review(fixture.request, fixture.auth, fixture.auth_secret)
                .await
                .unwrap();
            signer.shutdown().await.unwrap();
            // Synchronous reads still work; approving on a closed signer is refused as closed.
            assert_eq!(review.summary().unwrap().app_id, fixture.app_id);
            assert!(matches!(
                review.approve().await,
                Err(SignerFfiError::InvalidInput { reason }) if reason == "the signer is closed"
            ));
            // Failed approve on a closed signer did not consume the review.
            assert_eq!(review.summary().unwrap().app_id, fixture.app_id);
        }
    }
}
