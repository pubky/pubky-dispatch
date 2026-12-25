//! An in-memory service for the host's enrollment checks (Dispatch wire 7.4.1).

use crate::environment::{HostEnv, HostSession, session};
use crate::environment_fixtures::{SAMPLE_EXTRA_PATH, SAMPLE_PAIRED_PATH};
use crate::key_recovery::Environment;
use crate::signer::{Opener, bind_signer};
use crate::{
    AuthRequestInfo, HostHomeserver, HostStore, HostVault, KeyProviderLoss, NewKeyRecovery,
    ReceivingAppInfo, RecordsDiscardedConfirmation, RestoreConfirmation, RestoredSignerView,
    SignedDocView, Signer, SignerFfiError, TakeOverError, UserConfirmation, hand_over, protocol,
    restore, role::SignHere,
};
use pubky_dispatch_client::{
    clock::{Clock, TestClock},
    store::StoreHandle,
    testing::{DISPATCH_ORIGIN, Fault, START_MS, ScriptedDispatch},
    transport::{HttpConfig, MockTransport},
};
use pubky_dispatch_core::{
    keys::{AppKeys, IdentityKey},
    ops::OpKind,
    records::{
        AppCert, AppRecord, AppRecordBody, AppRequest, AppRequestBody, AuthRequest, app_record_path,
    },
};
use pubky_dispatch_signer::{IdentitySecret, Protocols};
use std::{
    collections::BTreeSet,
    fmt,
    sync::{Arc, Mutex, PoisonError},
};
use zeroize::Zeroize;

const ENROLL: &str = "/v1/enroll";

/// A joined app's App ID and the certificate it joined with (Dispatch spec 12.1 step 2).
type JoinedApp = ([u8; 16], AppCert);

/// An in-memory service where the identity has no account until it enrolls (Dispatch wire 7.4.1).
#[derive(uniffi::Object)]
pub struct FixtureService {
    service: Arc<ScriptedDispatch>,
    transport: Arc<MockTransport>,
    clock: Arc<TestClock>,
    homeserver: HostSession,
    protocols: Protocols,
    joined: Arc<Mutex<Vec<JoinedApp>>>,
}

impl fmt::Debug for FixtureService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureService(..)")
    }
}

impl FixtureService {
    /// The signer's environment at the scripted service (Dispatch wire 7.4.1).
    pub(crate) fn signer_env(&self, store: StoreHandle) -> HostEnv {
        HostEnv {
            store,
            transport: self.transport.clone(),
            clock: self.clock.clone(),
            homeserver: self.homeserver.clone(),
            protocols: self.protocols.clone(),
        }
    }

    /// The service answers the next request matching `fault` as it says.
    #[cfg(all(test, feature = "sqlite-store"))]
    pub(crate) fn fail_next(&self, fault: Fault) {
        self.service.fail_next(fault);
    }

    /// A `'static` factory for the signer's environment at the scripted service.
    pub(crate) fn signer_env_factory(
        &self,
    ) -> impl FnOnce(StoreHandle) -> HostEnv + Send + 'static {
        let transport = self.transport.clone();
        let clock = self.clock.clone();
        let homeserver = self.homeserver.clone();
        let protocols = self.protocols.clone();
        move |store| HostEnv {
            store,
            transport,
            clock,
            homeserver,
            protocols,
        }
    }
}

#[uniffi::export]
impl FixtureService {
    /// An unenrolled service for the identity of the fixed test seed from the key vectors
    /// (Dispatch wire 7.4.1).
    #[uniffi::constructor]
    pub fn new(
        mut seed: Vec<u8>,
        homeserver: Box<dyn HostHomeserver>,
    ) -> Result<Arc<Self>, SignerFfiError> {
        let secret = IdentitySecret::from_slice(&seed);
        seed.zeroize();
        let identity = IdentityKey::from_secret(*secret?.as_bytes());
        let clock = Arc::new(TestClock::new(START_MS));
        let service = ScriptedDispatch::unenrolled(&identity, [22; 32], clock.clone());
        Ok(Arc::new(Self {
            transport: service.transport(),
            service,
            clock,
            homeserver: session(homeserver, &HttpConfig::default()),
            protocols: protocol::registered()?,
            joined: Arc::new(Mutex::new(Vec::new())),
        }))
    }

    /// Commit this install's signer ID and enrollment nonce before discovery (Dispatch spec 4.3).
    pub async fn create_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            Opener::Create(origin),
        )
        .await
    }

    /// As [`FixtureService::create_signer`], with the signer's handle lost as a cancelled
    /// call can lose it: nothing drops it, and the signer stays open until
    /// [`crate::shutdown_signers`] (Dispatch spec 3.1).
    pub async fn create_signer_losing_handle(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<(), SignerFfiError> {
        let signer = self.create_signer(vault, store, origin).await?;
        std::mem::forget(signer);
        Ok(())
    }

    /// The signer whose records the store holds for the identity the vault holds the key of
    /// (Dispatch spec 4.3).
    pub async fn open_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(|handle| self.signer_env(handle), store, vault, Opener::Open).await
    }

    /// Set up a signer from the signer backup on the Homeserver, on a store that holds no
    /// records for the identity (Dispatch spec 12.8).
    pub async fn restore_signer(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: UserConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            restore::restore_new(confirmation),
        )
        .await
    }

    /// Restore from the signer backup over records the restore proves unusable (Dispatch
    /// spec 12.8).
    pub async fn restore_signer_over_unusable(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: RecordsDiscardedConfirmation,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        bind_signer(
            |handle| self.signer_env(handle),
            store,
            vault,
            restore::restore_over_unusable(confirmation),
        )
        .await
    }

    /// [`crate::SignerEnvironment::restore_own`] at the scripted service.
    pub async fn restore_own(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        signer_id: Vec<u8>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        let call = SignHere::own(&signer_id, confirmation)?;
        bind_signer(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// [`crate::SignerEnvironment::take_over_signing`] at the scripted service.
    pub async fn take_over_signing(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        confirmation: RestoreConfirmation,
    ) -> Result<RestoredSignerView, SignerFfiError> {
        let call = SignHere::take_over(confirmation);
        bind_signer(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// [`crate::SignerEnvironment::survey_key_recovery_new`] at the scripted service.
    pub async fn survey_key_recovery_new(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: Option<String>,
    ) -> Result<Arc<NewKeyRecovery>, SignerFfiError> {
        let environments: [Environment; 2] = [
            Box::new(self.signer_env_factory()),
            Box::new(self.signer_env_factory()),
        ];
        NewKeyRecovery::on_host(environments, vault, store, origin).await
    }

    /// [`crate::SignerEnvironment::survey_provider_loss_with_key`] at the scripted service.
    pub async fn survey_provider_loss_with_key(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
    ) -> Result<Arc<KeyProviderLoss>, SignerFfiError> {
        let environments: [Environment; 2] = [
            Box::new(self.signer_env_factory()),
            Box::new(self.signer_env_factory()),
        ];
        KeyProviderLoss::on_host(environments, vault, store, origin).await
    }

    /// The service applies the next enrollment and its answer is lost (Dispatch wire 7.4.1).
    pub fn lose_next_enroll_answer(&self) {
        self.service.fail_next(Fault::LoseAnswer {
            path: ENROLL.into(),
        });
    }

    /// The service loses its copy of the identity document (Dispatch spec 4.3).
    pub fn lose_identity(&self) {
        self.service.lose_identity();
    }

    /// The number of distinct enrollment bodies sent to this service (Dispatch wire 7.4.1).
    pub fn enrollments(&self) -> u64 {
        let bodies: BTreeSet<_> = self
            .transport
            .requests()
            .into_iter()
            .filter(|r| r.method == "POST" && r.path_and_query == ENROLL)
            .map(|r| r.body)
            .collect();
        u64::try_from(bodies.len()).unwrap_or(u64::MAX)
    }

    /// Enroll a signer, approve `apps` distinct sample apps and deliver each app's record at
    /// this service so every app is joined (Dispatch spec 12.1 step 2). For the host programs
    /// only: no production build exports it.
    pub async fn create_signer_with_joined_apps(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        origin: String,
        apps: u32,
    ) -> Result<Arc<Signer>, SignerFfiError> {
        if apps > 16 {
            return Err(SignerFfiError::InvalidInput {
                reason: "fixture supports at most 16 joined apps".into(),
            });
        }
        let signer = self.create_signer(vault, store, origin).await?;
        signer.resume().await?;
        self.join_apps(&signer, apps).await?;
        Ok(signer)
    }

    /// The App IDs joined by [`FixtureService::create_signer_with_joined_apps`], in approval
    /// order (Dispatch spec 12.1).
    pub fn joined_app_ids(&self) -> Vec<Vec<u8>> {
        self.joined
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(id, _)| id.to_vec())
            .collect()
    }

    /// The public facts the joined app `index` takes the identity over with, at this service
    /// (Dispatch wire 3.12). Its keys are fixed test keys, which no production build has:
    /// the 32 bytes `10 + index` then the 32 bytes `50 + index`, what the host's app-keys
    /// vault holds for it.
    pub fn joined_app_receiving(&self, index: u32) -> Result<ReceivingAppInfo, SignerFfiError> {
        let joined = self.joined.lock().unwrap_or_else(PoisonError::into_inner);
        let (_, cert) = usize::try_from(index)
            .ok()
            .and_then(|at| joined.get(at))
            .ok_or_else(|| SignerFfiError::InvalidInput {
                reason: "no joined app at that index".into(),
            })?;
        Ok(ReceivingAppInfo {
            identity: cert.identity().to_vec(),
            certificate: cert.signed().clone().into(),
            origin: DISPATCH_ORIGIN.to_owned(),
            service_key: self.service.service_key().to_vec(),
        })
    }

    /// The app request with which the app joined at `index` asks for the hand-over, sealed to
    /// the key [`crate::new_hand_over_key`] gave (Dispatch wire 3.9, 3.12).
    pub fn joined_app_hand_over_request(
        &self,
        index: u32,
        hand_over_key: Vec<u8>,
    ) -> Result<SignedDocView, SignerFfiError> {
        let tag = u8::try_from(index).unwrap_or(0);
        let (keys, _, mut body) = joined_app_request(tag);
        let hand_over_key = hand_over_key
            .try_into()
            .map_err(|_| SignerFfiError::InvalidInput {
                reason: "a hand-over key must be 32 bytes".into(),
            })?;
        body.handover_key = Some(hand_over_key);
        let request =
            AppRequest::sign(&keys, body).map_err(|failure| SignerFfiError::InvalidData {
                kind: (&failure).into(),
            })?;
        Ok(request.signed().clone().into())
    }

    /// [`crate::SignerEnvironment::receive_hand_over`] at the scripted service.
    pub async fn receive_hand_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        app_keys_vault: Box<dyn HostVault>,
        hand_over_key_vault: Box<dyn HostVault>,
        app: ReceivingAppInfo,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = hand_over::Receiving::receive(app, app_keys_vault, hand_over_key_vault)?;
        hand_over::bind_receiving(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// [`crate::SignerEnvironment::resume_take_over`] at the scripted service.
    pub async fn resume_take_over(
        &self,
        vault: Box<dyn HostVault>,
        store: Box<dyn HostStore>,
        hand_over_key_vault: Box<dyn HostVault>,
        identity: Vec<u8>,
    ) -> Result<Arc<Signer>, TakeOverError> {
        let call = hand_over::Receiving::resume(identity, hand_over_key_vault)?;
        hand_over::bind_receiving(|handle| self.signer_env(handle), store, vault, call).await
    }

    /// The service stores the next hand-over and its answer is lost (Dispatch wire 7.4.17).
    pub fn lose_next_hand_over_answer(&self) {
        self.service.fail_next(Fault::LoseAnswer {
            path: "/handover".into(),
        });
    }

    /// The service takes the next delivery of `identity.json` and its answer is lost
    /// (Dispatch wire 7.4.2).
    pub fn lose_next_identity_answer(&self) {
        self.service.fail_next(Fault::LoseAnswer {
            path: "/identity".into(),
        });
    }

    /// Mark `app_id` as departed at this service, as `POST /apps/{app_id}/leave` does
    /// (Dispatch wire 7.4.12).
    pub fn app_leave(&self, app_id: Vec<u8>) -> Result<(), SignerFfiError> {
        let id: [u8; 16] =
            app_id
                .as_slice()
                .try_into()
                .map_err(|_| SignerFfiError::InvalidInput {
                    reason: "an app ID must be 16 bytes".into(),
                })?;
        self.service
            .leave(id)
            .map_err(|_| SignerFfiError::InvalidInput {
                reason: "fixture app leave failed".into(),
            })
    }

    /// Record a pending full-bundle request for `app_id` at this service, as
    /// `POST /apps/{app_id}/keys` does (Dispatch wire 7.4.11).
    pub fn request_full_bundle(&self, app_id: Vec<u8>) -> Result<(), SignerFfiError> {
        let id: [u8; 16] =
            app_id
                .as_slice()
                .try_into()
                .map_err(|_| SignerFfiError::InvalidInput {
                    reason: "an app ID must be 16 bytes".into(),
                })?;
        self.service.request_full_bundle(id);
        Ok(())
    }
}

impl FixtureService {
    /// Approve `apps` distinct sample apps of fixed test keys on the enrolled `signer` and
    /// deliver each app's record at this service, so every app is joined (Dispatch spec
    /// 12.1 step 2). The keys of app `index` are the 32 bytes `10 + index` then the 32 bytes
    /// `50 + index`.
    pub(crate) async fn join_apps(&self, signer: &Signer, apps: u32) -> Result<(), SignerFfiError> {
        let mut joined = Vec::with_capacity(usize::try_from(apps).unwrap_or(0));
        for index in 0..apps {
            let tag = u8::try_from(index).unwrap_or(0);
            let (keys, auth, body) = joined_app_request(tag);
            let app_id = keys.app_id_bytes();
            let request =
                AppRequest::sign(&keys, body).map_err(|failure| SignerFfiError::InvalidData {
                    kind: (&failure).into(),
                })?;
            let cert = signer
                .call(move |native| {
                    Box::pin(async move {
                        let review = native.review(request.signed(), &auth)?;
                        let approved = native.approve(review).await?;
                        native.claim_delivered(&approved.request).await?;
                        let cert = native
                            .certificates()?
                            .into_iter()
                            .find(|c| c.app_id() == app_id)
                            .ok_or_else(|| SignerFfiError::InvalidInput {
                                reason: "approved certificate missing".into(),
                            })?;
                        Ok(cert)
                    })
                })
                .await?;
            let record = AppRecord::sign(
                &keys,
                AppRecordBody::new(&cert, Vec::new(), self.clock.now_ms()),
            )
            .map_err(|failure| SignerFfiError::InvalidData {
                kind: (&failure).into(),
            })?;
            self.service
                .app_op(
                    &keys,
                    OpKind::AppPut {
                        record: record.signed().clone(),
                    },
                )
                .map_err(|_| SignerFfiError::InvalidInput {
                    reason: "fixture app record delivery failed".into(),
                })?;
            joined.push((app_id, cert));
        }
        *self.joined.lock().unwrap_or_else(PoisonError::into_inner) = joined;
        Ok(())
    }
}

/// The fixed test keys of the joined app `tag`, its auth request, and its app request's members
/// ([`FixtureService::join_apps`]).
fn joined_app_request(tag: u8) -> (AppKeys, AuthRequest, AppRequestBody) {
    let keys = AppKeys::from_secrets([10 + tag; 32], [50 + tag; 32]);
    let auth = AuthRequest {
        client_id: format!("app-{tag}.example"),
        client_key: [80 + tag; 32],
        caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
        secret: [120 + tag; 32],
    };
    let body = AppRequestBody::new(&keys, vec!["sample-a".into()], &auth);
    (keys, auth, body)
}

/// The sample app the host programs approve: fixed test keys, which no production build has.
const SAMPLE_APP_SECRETS: ([u8; 32], [u8; 32]) = ([2; 32], [3; 32]);

/// A path the sample app asks for itself, read only, which no protocol adds (Dispatch wire
/// 3.9 step 3).
const SAMPLE_OWN_PATH: &str = "/pub/sample/own.json";

/// A signed sample app request and its auth request, built from fixed test keys for the host
/// programs only: no production build exports it (Dispatch wire 3.9).
#[derive(Clone, uniffi::Record)]
pub struct FixtureAppRequest {
    /// The signed app request in carrying form (Dispatch wire 2.2, 3.9).
    pub request: SignedDocView,
    /// The non-secret auth request fields (Dispatch wire 3.9).
    pub auth: AuthRequestInfo,
    /// The fixed 32-byte test auth request secret (Dispatch wire 3.9).
    pub auth_secret: Vec<u8>,
    /// The 16-byte sample App ID (Dispatch wire 3.9).
    pub app_id: Vec<u8>,
}

impl fmt::Debug for FixtureAppRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FixtureAppRequest(..)")
    }
}

/// Build a signed sample app request from fixed test keys for the host programs (Dispatch wire
/// 3.9). When `with_grant_paths` is true, requests both `sample-a:private-label` and `sample-b`
/// with the sample protocol's two grant paths and, last, one the app asks for itself, read only;
/// otherwise requests `sample-a:private-label` alone. No production build exports it.
#[uniffi::export]
pub fn fixture_sample_app_request(
    with_grant_paths: bool,
) -> Result<FixtureAppRequest, SignerFfiError> {
    let keys = AppKeys::from_secrets(SAMPLE_APP_SECRETS.0, SAMPLE_APP_SECRETS.1);
    let record_path = app_record_path(&keys.app_id_bytes());
    let (scopes, caps, secret) = if with_grant_paths {
        (
            vec!["sample-a:private-label".into(), "sample-b".into()],
            format!(
                "{record_path}:rw,{SAMPLE_EXTRA_PATH}:rw,{SAMPLE_PAIRED_PATH}:rw,\
                 {SAMPLE_OWN_PATH}:r"
            ),
            [0x19; 32],
        )
    } else {
        (
            vec!["sample-a:private-label".into()],
            format!("{record_path}:rw"),
            [0x09; 32],
        )
    };
    let auth = AuthRequest {
        client_id: "app.example".into(),
        client_key: [8; 32],
        caps: caps.clone(),
        secret,
    };
    let body = AppRequestBody::new(&keys, scopes, &auth);
    let request = AppRequest::sign(&keys, body).map_err(|failure| SignerFfiError::InvalidData {
        kind: (&failure).into(),
    })?;
    Ok(FixtureAppRequest {
        request: request.signed().clone().into(),
        auth: AuthRequestInfo {
            client_id: auth.client_id.clone(),
            client_key: auth.client_key.to_vec(),
            caps,
        },
        auth_secret: secret.to_vec(),
        app_id: keys.app_id_bytes().to_vec(),
    })
}

#[uniffi::export]
impl Signer {
    /// Approve the sample protocol's app of fixed test keys, with one private label, as a
    /// host would after the user confirmed it, and return its App ID (Dispatch spec 3.2).
    /// For the host programs only: no production build exports it.
    pub async fn fixture_approve_sample_app(&self) -> Result<Vec<u8>, SignerFfiError> {
        self.call(|signer| {
            Box::pin(async move {
                let keys = AppKeys::from_secrets(SAMPLE_APP_SECRETS.0, SAMPLE_APP_SECRETS.1);
                let auth = AuthRequest {
                    client_id: "app.example".into(),
                    client_key: [8; 32],
                    caps: format!("{}:rw", app_record_path(&keys.app_id_bytes())),
                    secret: [9; 32],
                };
                let body = AppRequestBody::new(&keys, vec!["sample-a:private-label".into()], &auth);
                let request = AppRequest::sign(&keys, body).map_err(|failure| {
                    SignerFfiError::InvalidData {
                        kind: (&failure).into(),
                    }
                })?;
                let review = signer.review(request.signed(), &auth)?;
                signer.approve(review).await?;
                Ok(keys.app_id_bytes().to_vec())
            })
        })
        .await
    }
}
