//! Fixtures for erasing an account and waiting for confirmation.

use std::sync::Arc;

use crate::common::{App, World};
use pubky_dispatch_client::store::MemoryStore;
use pubky_dispatch_client::transport::{MockTransport, Response};
use pubky_dispatch_core::keys::AppKeys;
use pubky_dispatch_core::records::{IdentityDoc, SIGNER_BACKUP_PATH, app_record_path};
use pubky_dispatch_signer::{Signer, SignerEnv};

/// The keys of the app that [`with_an_app`] approves.
pub(super) fn app_keys() -> AppKeys {
    AppKeys::from_secrets([3; 32], [4; 32])
}

/// An enrolled signer with one app approved, whose record the Homeserver publishes, and the
/// signer's store.
pub(super) async fn with_an_app(world: &World) -> (Signer, [u8; 16], Arc<MemoryStore>) {
    let (mut signer, store) = world.enrolled().await;
    let app = App::with_keys(app_keys(), &["notes"], None, [9; 32]);
    world.approve(&mut signer, &app).await;
    let id = app.keys.app_id_bytes();
    world
        .homeserver
        .set(&app_record_path(&id), b"the app's record".to_vec());
    (signer, id, store)
}

/// A copy of `signer`'s install, as on a cloned device, delivers the next version at the Dispatch
/// and writes the signer backup holding it: `signer`'s records are behind. Returns that version.
pub(super) fn a_clone_delivers_and_backs_up(world: &World, signer: &Signer) -> IdentityDoc {
    a_clone_backs_up(world, signer, true)
}

/// A clone writes a newer backup. If `delivers` is true the Dispatch also holds that version
/// (Dispatch wire 3.13).
pub(super) fn a_clone_backs_up(world: &World, signer: &Signer, delivers: bool) -> IdentityDoc {
    let mark = signer.identity_doc().unwrap().unwrap();
    a_clone_signs_on(world, &mark, signer.install_id(), delivers)
}

/// A clone signs the next version, optionally delivers it and writes its backup.
pub(super) fn a_clone_signs_on(
    world: &World,
    on: &IdentityDoc,
    install: [u8; 16],
    delivers: bool,
) -> IdentityDoc {
    use pubky_dispatch_core::keys::IdentityKey;
    use pubky_dispatch_core::records::{SignerBackup, SignerRecords};
    let next = world.other_install_version(on, install);
    if delivers {
        world.dispatch.deliver_identity(&next).unwrap();
    }
    let held = world.backup();
    let records = SignerRecords::new(
        IdentityKey::from_secret(world.key.secret_bytes()),
        next.clone(),
        held.account_created(),
        held.revoked_apps(),
        held.certs(),
        *held.limits(),
        held.bundle_parts(),
        Some(on.hash()),
    )
    .unwrap();
    let backup = SignerBackup::seal(&world.key, &records).unwrap();
    world
        .homeserver
        .set(SIGNER_BACKUP_PATH, serde_json::to_vec(&backup).unwrap());
    next
}

/// An environment whose every `GET /apps` gets an unsigned answer with the status the
/// returned cell holds, while it holds one; the Dispatch answers the rest.
pub(super) fn apps_answers(
    world: &World,
    store: Arc<MemoryStore>,
) -> (
    SignerEnv,
    Arc<MockTransport>,
    Arc<std::sync::Mutex<Option<u16>>>,
) {
    let dispatch = Arc::clone(&world.dispatch);
    let unsigned = Arc::new(std::sync::Mutex::new(None));
    let status = Arc::clone(&unsigned);
    let transport = Arc::new(MockTransport::with_handler(move |request| {
        let held = *status.lock().unwrap();
        if request.method == "GET"
            && request.path_and_query.ends_with("/apps")
            && let Some(status) = held
        {
            return Ok(Response {
                status,
                headers: Vec::new(),
                body: b"{}".to_vec(),
            });
        }
        dispatch.handle(request)
    }));
    let mut env = world.env(store);
    env.transport = transport.clone();
    (env, transport, unsigned)
}
