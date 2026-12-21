//! Approve an app with an open signer and the host's device-bound store (Dispatch spec 12.1).

use std::error::Error;

use pubky_dispatch_core::records::{AppRequest, AuthRequest};
use pubky_dispatch_core::sig::SignedDoc;
use pubky_dispatch_signer::{AppReview, ApprovalConsent, Refusal, Signer, SignerError};

/// A signer, relay, grant or durable-storage result returned to the host.
pub type HostResult<T> = Result<T, Box<dyn Error + Send + Sync>>;

/// One device-bound record per request hash. Never log the original auth request.
#[derive(Clone)]
pub enum SavedApproval {
    /// The user chose these capabilities. Grant delivery is still pending.
    Confirmed {
        /// The original signed app request.
        request: SignedDoc,
        /// The matching Pubky auth request, including its secret.
        auth: AuthRequest,
        /// The effective authority and selected paths the user confirmed, boxed since it
        /// holds every term shown.
        consent: Box<ApprovalConsent>,
    },
    /// The relay accepted the claim and the Homeserver confirmed the grant.
    GrantComplete,
}

/// Device-bound storage for one signer identity. Each write atomically replaces the
/// record and returns after it is durable. The host handles one approval at a time per request.
pub trait ApprovalStore {
    /// Read the device-bound record for this request, if present.
    fn read(&self, hash: &[u8; 32]) -> HostResult<Option<SavedApproval>>;
    /// Persist a confirmed review or replace it with its completed grant.
    fn save(&self, hash: &[u8; 32], approval: SavedApproval) -> HostResult<()>;
    /// Delete a delivered record or an uncommitted choice whose terms changed.
    fn remove(&self, hash: &[u8; 32]) -> HostResult<()>;
}

/// Show the review, applying the user's selected paths with `AppReview::decline`.
/// Returning false cancels a new request before anything is signed.
///
/// # Errors
///
/// Returns the signer's or the host adapter's error.
pub async fn approve_app(
    signer: &mut Signer,
    store: &impl ApprovalStore,
    request: &SignedDoc,
    auth: &AuthRequest,
    confirm: impl AsyncFnOnce(&mut AppReview) -> HostResult<bool>,
    send_companion_claim: impl AsyncFnOnce(&AuthRequest, &[u8]) -> HostResult<()>,
    approve_auth_with_capabilities: impl AsyncFnOnce(&AuthRequest, &str) -> HostResult<()>,
) -> HostResult<Option<[u8; 32]>> {
    let hash = AppRequest::verify(request)?.hash();
    if store.read(&hash)?.is_none() {
        let mut review = signer.review(request, auth)?;
        if !confirm(&mut review).await? {
            return Ok(None);
        }
        store.save(
            &hash,
            SavedApproval::Confirmed {
                request: request.clone(),
                auth: auth.clone(),
                consent: Box::new(review.consent()),
            },
        )?;
    }
    resume_approval(
        signer,
        store,
        &hash,
        send_companion_claim,
        approve_auth_with_capabilities,
    )
    .await?;
    Ok(Some(hash))
}

/// On restart, call this for each saved request. The relay callback encrypts the claim.
/// The grant callback confirms the grant for exactly the signer's selected capabilities.
/// Both adapters must recognize an already completed delivery if its response was lost.
///
/// # Errors
///
/// A changed, uncommitted approval is cleared and returns [`Refusal::ApprovalChanged`].
/// Call [`approve_app`] to show the new terms. A refusal of the request itself, such as an
/// app revoked or a protocol no longer registered, also clears it and is returned: that
/// approval ends. Other errors leave the record for retry.
pub async fn resume_approval(
    signer: &mut Signer,
    store: &impl ApprovalStore,
    hash: &[u8; 32],
    send_companion_claim: impl AsyncFnOnce(&AuthRequest, &[u8]) -> HostResult<()>,
    approve_auth_with_capabilities: impl AsyncFnOnce(&AuthRequest, &str) -> HostResult<()>,
) -> HostResult<()> {
    match store.read(hash)? {
        None => return Ok(()),
        Some(SavedApproval::GrantComplete) => {}
        Some(SavedApproval::Confirmed {
            request,
            auth,
            consent,
        }) => {
            let original = AppRequest::verify(&request)?;
            if original.hash() != *hash || !original.binds(&auth) {
                return Err("saved approval does not match its requests".into());
            }
            signer.resume().await?;
            let approved = match signer.approved(hash)? {
                Some(approved) => approved,
                // Signed and held back: the record stays, and a later resume releases it.
                None if signer.holds_claim(hash)? => {
                    return Err("the approval's claim is held back".into());
                }
                None => {
                    let fresh = match signer.review(&request, &auth) {
                        Ok(fresh) => fresh,
                        Err(error @ SignerError::Refused(_)) => {
                            store.remove(hash)?;
                            return Err(error.into());
                        }
                        Err(error) => return Err(error.into()),
                    };
                    let result = match consent.apply_to(fresh) {
                        Ok(review) => signer.approve(review).await,
                        Err(error) => Err(error),
                    };
                    if matches!(result, Err(SignerError::Refused(Refusal::ApprovalChanged))) {
                        store.remove(hash)?;
                    }
                    result?
                }
            };
            send_companion_claim(&auth, &approved.claim).await?;
            approve_auth_with_capabilities(&auth, &approved.caps).await?;
            store.save(hash, SavedApproval::GrantComplete)?;
        }
    }
    signer.claim_delivered(hash).await?;
    store.remove(hash)
}
