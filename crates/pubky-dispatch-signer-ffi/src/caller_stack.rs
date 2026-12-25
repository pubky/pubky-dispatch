//! The stack a foreign caller lends the exports. A Swift caller polls an export's future on a
//! concurrency worker thread with a 512 KiB stack, and every frame between the export and
//! the bindings' runtime runs there, the runtime's first build included. These tests poll each
//! export the same way, on a thread of a chosen size with an executor of their own, in a
//! child process, so that a stack overflow fails the test that names the export rather than
//! the whole run.
//!
//! The sizes are of the default debug profile, where frames are largest. A release build
//! needs far less, and passes them with room to spare.

use crate::test_host::MemoryHost;
use crate::{
    HomeserverFailure, HostHomeserver, HostSecret, HostVault, RefusalKind, RestoreConfirmation,
    SignerEnvironment, SignerFfiError, SignerStatus, TransportOptions, UserConfirmation,
    VaultAddOutcome, VaultFailure, create_keyring, open_keyring, protocol, release_owed_locks,
    shutdown_signers,
};
use std::collections::BTreeMap;
use std::future::Future;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

/// The stack of a Swift concurrency worker thread.
const SWIFT_WORKER_STACK: usize = 512 * 1024;

/// A quarter of it: the exports keep within this, so that growth shows long before a host's
/// thread overflows, with room left for the host's own frames above them. The deepest of
/// them, a first call that builds the runtime, needs about 24 KiB in a debug build.
const GUARDED_STACK: usize = 128 * 1024;

/// The stack the tests' own set-up runs on, out of the measure.
const SET_UP_STACK: usize = 8 * 1024 * 1024;

/// Names the probe a child process runs, as `name=bytes`.
const PROBE: &str = "SIGNER_FFI_CALLER_STACK_PROBE";

const ORIGIN: &str = "https://dispatch.example";

/// Drive `future` to its end on this thread, as a foreign caller does: it is moved to the
/// heap, polled here, and this thread sleeps between its wakes. No runtime of its own.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    // Keep the future off the stack we measure, as a foreign caller does.
    #[allow(unknown_lints, clippy::unnecessary_box_pin)]
    let mut future = Box::pin(future);
    loop {
        if let Poll::Ready(answer) = future.as_mut().poll(&mut cx) {
            return answer;
        }
        std::thread::park();
    }
}

/// Run `call` on a thread of `stack` bytes named after `name`: an overflow there names it.
fn on_thread<T: Send + 'static>(
    name: &str,
    stack: usize,
    call: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::Builder::new()
        .name(format!("caller {name}"))
        .stack_size(stack)
        .spawn(call)
        .unwrap()
        .join()
        .unwrap()
}

/// The kind of refusal `result` is: any other answer fails the probe, naming it.
fn refusal<T>(result: Result<T, SignerFfiError>) -> RefusalKind {
    match result {
        Err(SignerFfiError::Refused { kind, .. }) => kind,
        Err(other) => panic!("not a refusal: {other:?}"),
        Ok(_) => panic!("not refused"),
    }
}

#[derive(Clone, Default)]
struct Vault(Arc<Mutex<Option<Vec<u8>>>>);

impl Vault {
    fn seeded() -> Self {
        Self(Arc::new(Mutex::new(Some(vec![0x42; 32]))))
    }

    fn boxed(&self) -> Box<dyn HostVault> {
        Box::new(self.clone())
    }
}

impl HostVault for Vault {
    fn load(&self) -> Result<Option<Vec<u8>>, VaultFailure> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn add(&self, secret: Vec<u8>) -> Result<VaultAddOutcome, VaultFailure> {
        let mut held = self.0.lock().unwrap();
        if held.is_some() {
            return Ok(VaultAddOutcome::Occupied);
        }
        *held = Some(secret);
        Ok(VaultAddOutcome::Stored)
    }

    fn delete(&self, expected: Vec<u8>) -> Result<(), VaultFailure> {
        let mut held = self.0.lock().unwrap();
        if held.as_ref() == Some(&expected) {
            *held = None;
        }
        Ok(())
    }
}

#[derive(Default)]
struct Home(Mutex<BTreeMap<String, Vec<u8>>>);

#[async_trait::async_trait]
impl HostHomeserver for Arc<Home> {
    async fn get(&self, path: String, _limit: u64) -> Result<Option<Vec<u8>>, HomeserverFailure> {
        Ok(self.0.lock().unwrap().get(&path).cloned())
    }

    async fn put(&self, path: String, bytes: Vec<u8>) -> Result<(), HomeserverFailure> {
        self.0.lock().unwrap().insert(path, bytes);
        Ok(())
    }

    async fn delete(&self, path: String) -> Result<(), HomeserverFailure> {
        self.0.lock().unwrap().remove(&path);
        Ok(())
    }
}

/// What a host holds: an environment, an identity vault with its seed and a host store, and
/// for the built-in store a store key vault and a store directory, each new.
struct Host {
    env: Arc<SignerEnvironment>,
    vault: Vault,
    store: MemoryHost,
    #[cfg(feature = "sqlite-store")]
    key_vault: Vault,
    #[cfg(feature = "sqlite-store")]
    store_dir: String,
    #[cfg(feature = "sqlite-store")]
    _dir: tempfile::TempDir,
}

impl Host {
    fn new() -> Self {
        protocol::sample().unwrap();
        let home = Arc::new(Home::default());
        let env = SignerEnvironment::new(Box::new(home), TransportOptions::default()).unwrap();
        #[cfg(feature = "sqlite-store")]
        let dir = tempfile::tempdir().unwrap();
        Self {
            env,
            vault: Vault::seeded(),
            store: MemoryHost::default(),
            #[cfg(feature = "sqlite-store")]
            key_vault: Vault::default(),
            #[cfg(feature = "sqlite-store")]
            store_dir: dir.path().join("store").to_string_lossy().into_owned(),
            #[cfg(feature = "sqlite-store")]
            _dir: dir,
        }
    }
}

/// One export, called as a foreign caller calls it, on a thread of `stack` bytes, in a process
/// whose runtime isn't built yet unless the export needs a signer first: then the set-up
/// builds it, and the set-up and the clean-up run out of the measure. An export a host can't
/// reach in this build, or a name no export has, is `None`.
fn probe(name: &str, stack: usize) -> Option<()> {
    if name == "deeper_than_its_thread" {
        // Before any set-up, so the failing child leaves nothing behind.
        on_thread(name, stack, || {
            let frame = std::hint::black_box([1u8; 2 * GUARDED_STACK]);
            assert_eq!(frame[std::hint::black_box(0)], 1);
        });
        return Some(());
    }
    let host = Host::new();
    let env = host.env.clone();
    let (vault, store) = (host.vault.clone(), host.store.clone());
    let set_up = |call: Box<dyn FnOnce() + Send>| on_thread("set-up", SET_UP_STACK, call);
    let measured = |call: Box<dyn FnOnce() + Send>| on_thread(name, stack, call);
    match name {
        "create_keyring" => measured(Box::new(move || {
            block_on(create_keyring(Vault::default().boxed())).unwrap();
        })),
        "open_keyring" => measured(Box::new(move || {
            block_on(open_keyring(vault.boxed())).unwrap();
        })),
        "backup_public_key" => {
            let keyring = on_thread("set-up", SET_UP_STACK, move || {
                block_on(open_keyring(vault.boxed())).unwrap()
            });
            measured(Box::new(move || {
                block_on(keyring.backup_public_key()).unwrap();
            }));
        }
        "public_identity" => measured(Box::new(move || {
            let secret = HostSecret::new(vec![0x42; 32]).unwrap();
            block_on(secret.public_identity()).unwrap();
        })),
        "create_signer" => measured(Box::new(move || {
            let signer =
                block_on(env.create_signer(vault.boxed(), store.boxed(), ORIGIN.into())).unwrap();
            // No service here: a new install enrolls.
            assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
            block_on(signer.shutdown()).unwrap();
        })),
        "open_signer" => {
            let (opening, held) = (env.clone(), store.clone());
            set_up(Box::new(move || {
                let signer =
                    block_on(env.create_signer(vault.boxed(), store.boxed(), ORIGIN.into()))
                        .unwrap();
                block_on(signer.shutdown()).unwrap();
            }));
            let vault = host.vault.clone();
            measured(Box::new(move || {
                let signer = block_on(opening.open_signer(vault.boxed(), held.boxed())).unwrap();
                // No service here: a new install enrolls.
                assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
                block_on(signer.shutdown()).unwrap();
            }));
        }
        "restore_signer" => measured(Box::new(move || {
            let restore = env.restore_signer(
                vault.boxed(),
                store.boxed(),
                UserConfirmation::ShownAndConfirmed,
            );
            // No backup on the Homeserver: the refusal, after the backup's read.
            assert_eq!(refusal(block_on(restore)), RefusalKind::NoBackup);
        })),
        "restore_own" | "take_over_signing" => {
            let own = name == "restore_own";
            measured(Box::new(move || {
                let confirmed = RestoreConfirmation::ByOwnAction;
                // Nothing is published: no copy shows a signer.
                let restored = if own {
                    let id = vec![7; 16];
                    block_on(env.restore_own(vault.boxed(), store.boxed(), id, confirmed))
                } else {
                    block_on(env.take_over_signing(vault.boxed(), store.boxed(), confirmed))
                };
                assert_eq!(refusal(restored), RefusalKind::KeyRecovery);
            }));
        }
        "survey_key_recovery_new" => measured(Box::new(move || {
            let survey = env.survey_key_recovery_new(vault.boxed(), store.boxed(), None);
            assert_eq!(refusal(block_on(survey)), RefusalKind::KeyRecovery);
        })),
        "survey_provider_loss_with_key" => measured(Box::new(move || {
            let survey =
                env.survey_provider_loss_with_key(vault.boxed(), store.boxed(), ORIGIN.into());
            // No service here to answer the account discovery.
            assert!(matches!(
                block_on(survey),
                Err(SignerFfiError::Service { .. })
            ));
        })),
        "drop_signer" => {
            let signer = on_thread("set-up", SET_UP_STACK, move || {
                block_on(env.create_signer(vault.boxed(), store.boxed(), ORIGIN.into())).unwrap()
            });
            // The last handle goes on the host's thread, which starts the close there.
            measured(Box::new(move || drop(signer)));
            let held = host.store.clone();
            set_up(Box::new(move || {
                block_on(shutdown_signers(held.boxed())).unwrap()
            }));
        }
        "cancel_create_signer" => measured(Box::new(move || {
            // Polled once, then given up, as by a host that cancels its task.
            let mut create =
                Box::pin(env.create_signer(vault.boxed(), store.boxed(), ORIGIN.into()));
            let waker = Waker::noop();
            let polled = create.as_mut().poll(&mut Context::from_waker(waker));
            assert!(polled.is_pending());
            drop(create);
        })),
        "signer_call" | "shutdown" => {
            let signer = on_thread("set-up", SET_UP_STACK, move || {
                block_on(env.create_signer(vault.boxed(), store.boxed(), ORIGIN.into())).unwrap()
            });
            let shutting = signer.clone();
            if name == "signer_call" {
                measured(Box::new(move || {
                    block_on(signer.apps()).unwrap();
                }));
            } else {
                measured(Box::new(move || {
                    block_on(signer.shutdown()).unwrap();
                }));
            }
            set_up(Box::new(move || drop(block_on(shutting.shutdown()))));
        }
        "shutdown_signers" => measured(Box::new(move || {
            block_on(shutdown_signers(store.boxed())).unwrap();
        })),
        "release_owed_locks" => measured(Box::new(move || {
            block_on(release_owed_locks(store.boxed())).unwrap();
        })),
        // The lifecycle a host runs first on its own store, from a process whose runtime
        // isn't built yet: each call on a thread of its own of `stack` bytes. With the test
        // fixtures, a restore from the signer backup onto a new store ends it.
        "host_store_lifecycle" => {
            let call = |step: &str, work: Box<dyn FnOnce() + Send>| on_thread(step, stack, work);
            let (first, again, surveying) = (env.clone(), env.clone(), env.clone());
            let (id, held) = (vault.clone(), store.clone());
            let signer = on_thread("create_signer", stack, move || {
                block_on(first.create_signer(id.boxed(), held.boxed(), ORIGIN.into())).unwrap()
            });
            call(
                "shutdown",
                Box::new(move || block_on(signer.shutdown()).unwrap()),
            );
            let (id, held) = (vault.clone(), store.clone());
            let reopened = on_thread("open_signer", stack, move || {
                block_on(again.open_signer(id.boxed(), held.boxed())).unwrap()
            });
            call(
                "shutdown",
                Box::new(move || block_on(reopened.shutdown()).unwrap()),
            );
            let (id, fresh) = (vault.clone(), MemoryHost::default());
            call(
                "survey_key_recovery_new",
                Box::new(move || {
                    let survey = surveying.survey_key_recovery_new(id.boxed(), fresh.boxed(), None);
                    assert_eq!(refusal(block_on(survey)), RefusalKind::KeyRecovery);
                }),
            );
            call(
                "shutdown_signers",
                Box::new(move || block_on(shutdown_signers(store.boxed())).unwrap()),
            );
            call(
                "open_keyring",
                Box::new(move || drop(block_on(open_keyring(vault.boxed())).unwrap())),
            );
            #[cfg(feature = "test-fixtures")]
            fixture_probe("restore_signer_from_backup", stack);
        }
        _ => {
            return sqlite_probe(name, &host, stack)
                .or_else(|| take_over_probe(name, stack))
                .or_else(|| fixture_probe(name, stack));
        }
    }
    Some(())
}

#[cfg(feature = "sqlite-store")]
fn sqlite_probe(name: &str, host: &Host, stack: usize) -> Option<()> {
    use crate::{RecordsDiscardedConfirmation, checkpoint_sqlite_store, shutdown_sqlite_signers};

    let env = host.env.clone();
    let (vault, key_vault) = (host.vault.clone(), host.key_vault.clone());
    let store_dir = host.store_dir.clone();
    let measured = |call: Box<dyn FnOnce() + Send>| on_thread(name, stack, call);
    let created = || {
        let (env, vault, key_vault, store_dir) = (
            env.clone(),
            vault.clone(),
            key_vault.clone(),
            store_dir.clone(),
        );
        on_thread("set-up", SET_UP_STACK, move || {
            let create = env.create_signer_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                ORIGIN.into(),
            );
            let signer = block_on(create).unwrap();
            block_on(signer.shutdown()).unwrap();
        });
    };
    match name {
        "create_signer_sqlite" => measured(Box::new(move || {
            let create = env.create_signer_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                ORIGIN.into(),
            );
            let signer = block_on(create).unwrap();
            // No service here: a new install enrolls.
            assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
            block_on(signer.shutdown()).unwrap();
        })),
        "open_signer_sqlite" => {
            created();
            measured(Box::new(move || {
                let open = env.open_signer_sqlite(vault.boxed(), store_dir, key_vault.boxed());
                let signer = block_on(open).unwrap();
                // No service here: a new install enrolls.
                assert_eq!(signer.status().unwrap(), SignerStatus::Enrolling);
                block_on(signer.shutdown()).unwrap();
            }));
        }
        "restore_signer_sqlite" => measured(Box::new(move || {
            let restore = env.restore_signer_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                UserConfirmation::ShownAndConfirmed,
            );
            assert_eq!(refusal(block_on(restore)), RefusalKind::NoBackup);
        })),
        "restore_signer_over_unusable_sqlite" => measured(Box::new(move || {
            let restore = env.restore_signer_over_unusable_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                RecordsDiscardedConfirmation::ShownAndConfirmed,
            );
            assert_eq!(refusal(block_on(restore)), RefusalKind::NotSetUp);
        })),
        "restore_own_sqlite" | "take_over_signing_sqlite" => {
            let own = name == "restore_own_sqlite";
            measured(Box::new(move || {
                let confirmed = RestoreConfirmation::ByOwnAction;
                let (vault, key_vault) = (vault.boxed(), key_vault.boxed());
                let restored = if own {
                    let id = vec![7; 16];
                    block_on(env.restore_own_sqlite(vault, store_dir, key_vault, id, confirmed))
                } else {
                    block_on(env.take_over_signing_sqlite(vault, store_dir, key_vault, confirmed))
                };
                assert_eq!(refusal(restored), RefusalKind::KeyRecovery);
            }));
        }
        "survey_key_recovery_new_sqlite" => measured(Box::new(move || {
            let survey = env.survey_key_recovery_new_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                None,
            );
            assert_eq!(refusal(block_on(survey)), RefusalKind::KeyRecovery);
        })),
        "survey_provider_loss_with_key_sqlite" => measured(Box::new(move || {
            let survey = env.survey_provider_loss_with_key_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                ORIGIN.into(),
            );
            assert!(matches!(
                block_on(survey),
                Err(SignerFfiError::Service { .. })
            ));
        })),
        "shutdown_sqlite_signers" => measured(Box::new(move || {
            block_on(shutdown_sqlite_signers(store_dir)).unwrap();
        })),
        "checkpoint_sqlite_store" => {
            created();
            measured(Box::new(move || {
                block_on(checkpoint_sqlite_store(store_dir, key_vault.boxed())).unwrap();
            }));
        }
        // The lifecycle a host runs first, from a process whose runtime isn't built yet, a
        // restore from the signer backup ending it with the test fixtures:
        // each call on a thread of its own of `stack` bytes.
        "sqlite_lifecycle" => {
            let call = |step: &str, work: Box<dyn FnOnce() + Send>| on_thread(step, stack, work);
            let (first, again) = (env.clone(), env.clone());
            let (dir, reopened_dir) = (store_dir.clone(), store_dir.clone());
            let (id, key) = (vault.clone(), key_vault.clone());
            let signer = on_thread("create_signer_sqlite", stack, move || {
                block_on(first.create_signer_sqlite(id.boxed(), dir, key.boxed(), ORIGIN.into()))
                    .unwrap()
            });
            call(
                "shutdown",
                Box::new(move || block_on(signer.shutdown()).unwrap()),
            );
            let (id, key) = (vault.clone(), key_vault.clone());
            let reopened = on_thread("open_signer_sqlite", stack, move || {
                block_on(again.open_signer_sqlite(id.boxed(), reopened_dir, key.boxed())).unwrap()
            });
            call(
                "shutdown",
                Box::new(move || block_on(reopened.shutdown()).unwrap()),
            );
            let fresh = Host::new();
            call(
                "survey_key_recovery_new_sqlite",
                Box::new(move || {
                    let survey = fresh.env.survey_key_recovery_new_sqlite(
                        fresh.vault.boxed(),
                        fresh.store_dir.clone(),
                        fresh.key_vault.boxed(),
                        None,
                    );
                    assert_eq!(refusal(block_on(survey)), RefusalKind::KeyRecovery);
                }),
            );
            call(
                "shutdown_sqlite_signers",
                Box::new(move || block_on(shutdown_sqlite_signers(store_dir)).unwrap()),
            );
            call(
                "open_keyring",
                Box::new(move || drop(block_on(open_keyring(vault.boxed())).unwrap())),
            );
            #[cfg(feature = "test-fixtures")]
            fixture_probe("restore_signer_sqlite_from_backup", stack);
        }
        _ => return None,
    }
    Some(())
}

#[cfg(not(feature = "sqlite-store"))]
fn sqlite_probe(_: &str, _: &Host, _: usize) -> Option<()> {
    None
}

/// The exports a host reaches in this build, each through its own path to the runtime.
fn exports() -> Vec<&'static str> {
    let mut names = vec![
        "create_keyring",
        "open_keyring",
        "backup_public_key",
        "public_identity",
        "create_signer",
        "open_signer",
        "restore_signer",
        "restore_own",
        "take_over_signing",
        "survey_key_recovery_new",
        "survey_provider_loss_with_key",
        "signer_call",
        "shutdown",
        "drop_signer",
        "cancel_create_signer",
        "shutdown_signers",
        "release_owed_locks",
    ];
    if cfg!(feature = "sqlite-store") {
        names.extend([
            "create_signer_sqlite",
            "open_signer_sqlite",
            "restore_signer_sqlite",
            "restore_signer_over_unusable_sqlite",
            "restore_own_sqlite",
            "take_over_signing_sqlite",
            "survey_key_recovery_new_sqlite",
            "survey_provider_loss_with_key_sqlite",
            "shutdown_sqlite_signers",
            "checkpoint_sqlite_store",
        ]);
    }
    if cfg!(feature = "test-fixtures") {
        names.extend([
            "receive_hand_over",
            "resume_take_over",
            "review",
            "review_link",
            "approve_link",
            "resume_approvals",
            "restore_signer_from_backup",
            "restore_signer_over_unusable",
            "take_over_signing_from_backup",
            "take_over_signing_with_the_key_alone",
            "recover",
            "recover_over_unusable",
            "declare",
        ]);
        if cfg!(feature = "sqlite-store") {
            names.extend([
                "receive_hand_over_sqlite",
                "resume_take_over_sqlite",
                "restore_signer_sqlite_from_backup",
            ]);
        }
    }
    names
}

/// An export that needs a signing install backed up through the scripted service first, on a
/// thread of `stack` bytes; the set-up and the clean-up run out of the measure. Each ends
/// well: a restore, from the signer backup or over records it proves unusable, a recovery
/// with the identity key alone, a provider loss declared with it, a review of an app's
/// request, and the calls that approve by a sign-in link.
#[cfg(feature = "test-fixtures")]
fn fixture_probe(name: &str, stack: usize) -> Option<()> {
    use crate::restore::tests::{CONFIRMED, DISCARDED, Home, Vault as Seeded, damage, enrolled};
    use pubky_dispatch_core::records::SIGNER_BACKUP_PATH;

    let set_up = |call: Box<dyn FnOnce() + Send>| on_thread("set-up", SET_UP_STACK, call);
    let measured = |call: Box<dyn FnOnce() + Send>| on_thread(name, stack, call);
    let signing = |signer: Arc<crate::Signer>| {
        assert_eq!(signer.status().unwrap(), SignerStatus::Signing);
        block_on(signer.shutdown()).unwrap();
    };
    if matches!(name, "review_link" | "approve_link" | "resume_approvals") {
        link_approval_probe(name, stack);
        return Some(());
    }
    let home = Home::default();
    let enrolling = home.clone();
    let (service, old, host) = on_thread("set-up", SET_UP_STACK, move || {
        block_on(enrolled(&enrolling))
    });
    if name == "review" {
        let request = crate::fixture_sample_app_request(true).unwrap();
        let reviewing = old.clone();
        measured(Box::new(move || {
            let review = reviewing.review(request.request, request.auth, request.auth_secret);
            block_on(review).unwrap();
        }));
        set_up(Box::new(move || block_on(old.shutdown()).unwrap()));
        return Some(());
    }
    set_up(Box::new(move || block_on(old.shutdown()).unwrap()));
    match name {
        "restore_signer_from_backup" => measured(Box::new(move || {
            let restore =
                service.restore_signer(Box::new(Seeded), MemoryHost::default().boxed(), CONFIRMED);
            signing(block_on(restore).unwrap());
        })),
        "restore_signer_over_unusable" => {
            damage(&host);
            measured(Box::new(move || {
                let restore =
                    service.restore_signer_over_unusable(Box::new(Seeded), host.boxed(), DISCARDED);
                signing(block_on(restore).unwrap());
            }));
        }
        "take_over_signing_from_backup" | "take_over_signing_with_the_key_alone" => {
            // The deepest paths: the backup over usable records, and the key alone over
            // damaged ones.
            if name == "take_over_signing_with_the_key_alone" {
                home.take(SIGNER_BACKUP_PATH).unwrap();
                damage(&host);
            }
            measured(Box::new(move || {
                let confirmed = RestoreConfirmation::ByOwnAction;
                let taken = service.take_over_signing(Box::new(Seeded), host.boxed(), confirmed);
                signing(block_on(taken).unwrap().signer);
            }));
        }
        "recover" | "recover_over_unusable" => {
            // With no signer backup, the identity key alone recovers.
            home.take(SIGNER_BACKUP_PATH).unwrap();
            let over = name == "recover_over_unusable";
            let store = if over {
                damage(&host);
                host
            } else {
                MemoryHost::default()
            };
            let recovery = on_thread("set-up", SET_UP_STACK, move || {
                block_on(service.survey_key_recovery_new(Box::new(Seeded), store.boxed(), None))
                    .unwrap()
            });
            measured(Box::new(move || {
                let recovered = if over {
                    block_on(recovery.recover_over_unusable(Vec::new(), DISCARDED))
                } else {
                    block_on(recovery.recover(Vec::new(), CONFIRMED))
                };
                signing(recovered.unwrap());
            }));
        }
        "declare" => {
            let loss = on_thread("set-up", SET_UP_STACK, move || {
                let survey = service.survey_provider_loss_with_key(
                    Box::new(Seeded),
                    MemoryHost::default().boxed(),
                    ORIGIN.into(),
                );
                block_on(survey).unwrap()
            });
            measured(Box::new(move || {
                signing(block_on(loss.declare(Vec::new(), CONFIRMED)).unwrap());
            }));
        }
        #[cfg(feature = "sqlite-store")]
        "restore_signer_sqlite_from_backup" => {
            let dir = tempfile::tempdir().unwrap();
            let store_dir = dir.path().join("restored").to_string_lossy().into_owned();
            measured(Box::new(move || {
                // What `restore_signer_sqlite` runs, in the scripted service's environment.
                let restore = crate::sqlite_store::bind_signer_sqlite(
                    service.signer_env_factory(),
                    store_dir,
                    Vault::default().boxed(),
                    Box::new(Seeded),
                    crate::restore::restore_new(CONFIRMED),
                );
                signing(block_on(restore).unwrap());
            }));
        }
        _ => return None,
    }
    Some(())
}

/// The call `name` of an approval by a sign-in link, which reaches a relay on loopback.
#[cfg(feature = "test-fixtures")]
fn link_approval_probe(name: &str, stack: usize) {
    use crate::restore::tests::{Home, signing};
    use crate::{FixtureRelay, GrantAnswer, GrantFailure, HostGrants, LinkApprovalOutcome};

    struct Granting;
    #[async_trait::async_trait]
    impl HostGrants for Granting {
        async fn approve_grant(&self, _: String, _: String) -> Result<GrantAnswer, GrantFailure> {
            Ok(GrantAnswer::Done)
        }
    }

    let (relay, signer) = on_thread("set-up", SET_UP_STACK, || {
        let (_, signer, _) = block_on(signing(&Home::default()));
        (FixtureRelay::new().unwrap(), signer)
    });
    let link = relay.sign_in_link(true).unwrap();
    let reviewing = signer.clone();
    let review_stack = if name == "review_link" {
        stack
    } else {
        SET_UP_STACK
    };
    let review = on_thread("review_link", review_stack, move || {
        block_on(reviewing.review_link(link)).unwrap()
    });
    if name != "review_link" {
        // What is left for a resume: the relay refused the claim.
        let resuming = name == "resume_approvals";
        relay.refuse_posts(resuming);
        let approve_stack = if resuming { SET_UP_STACK } else { stack };
        let outcome = on_thread("approve_link", approve_stack, move || {
            block_on(review.approve_link(Box::new(Granting))).unwrap()
        });
        if resuming {
            assert_eq!(outcome, LinkApprovalOutcome::Pending);
            relay.refuse_posts(false);
            let resuming = signer.clone();
            let resumed = on_thread(name, stack, move || {
                block_on(resuming.resume_approvals(Box::new(Granting))).unwrap()
            });
            assert_eq!(resumed.approvals[0].outcome, LinkApprovalOutcome::Completed);
        } else {
            assert_eq!(outcome, LinkApprovalOutcome::Completed);
        }
    }
    on_thread("set-up", SET_UP_STACK, move || {
        block_on(signer.shutdown()).unwrap();
    });
}

#[cfg(not(feature = "test-fixtures"))]
fn fixture_probe(_: &str, _: usize) -> Option<()> {
    None
}

/// A take-over of a hand-over the scripted service holds, received or resumed, on a host store
/// or the built-in one, as its export runs it: the form checks on the caller's thread, then
/// the certificate's check and the app's keys read on the call's own. The set-up, an old
/// signer that hands over, and for a resume a first take-over whose answer is lost, and the
/// clean-up run out of the measure.
#[cfg(feature = "test-fixtures")]
fn take_over_probe(name: &str, stack: usize) -> Option<()> {
    use crate::hand_over::tests::{CONFIRMED, TestVault, app_keys, asked, old_signer, world};
    use crate::hand_over::{Receiving, bind_receiving};
    use crate::{Signer, TakeOverError};

    let (resume, sqlite) = match name {
        "receive_hand_over" => (false, false),
        "resume_take_over" => (true, false),
        "receive_hand_over_sqlite" => (false, true),
        "resume_take_over_sqlite" => (true, true),
        _ => return None,
    };
    if sqlite && !cfg!(feature = "sqlite-store") {
        return None;
    }
    let (service, _, old_vault) = world();
    let (old, identity, app, one_time) = on_thread("set-up", SET_UP_STACK, {
        let service = service.clone();
        move || {
            block_on(async {
                let (old, _) = old_signer(&service, &old_vault, 1).await;
                let (one_time, request) = asked(&service, 0).await;
                old.hand_over_to(request, CONFIRMED).await.unwrap();
                let identity = old.identity().unwrap();
                let app = service.joined_app_receiving(0).unwrap();
                (old, identity, app, one_time)
            })
        }
    });
    // Kept to the end of the probe, past the clean-up.
    #[cfg(feature = "sqlite-store")]
    let dir = tempfile::tempdir().unwrap();
    #[cfg(feature = "sqlite-store")]
    let (store_dir, key_vault) = (
        dir.path().join("new").to_string_lossy().into_owned(),
        TestVault::empty(),
    );
    let store = MemoryHost::default();
    let vault = TestVault::empty();
    let losing = service.clone();
    #[cfg(feature = "sqlite-store")]
    let shutting = store_dir.clone();
    // The export, from the call's form checks to its answer.
    let take_over = Arc::new(move |resume: bool| -> Result<Arc<Signer>, TakeOverError> {
        let call = if resume {
            Receiving::resume(identity.clone(), one_time.boxed())?
        } else {
            let app_keys_vault = TestVault::holding(app_keys(0)).boxed();
            Receiving::receive(app.clone(), app_keys_vault, one_time.boxed())?
        };
        #[cfg(feature = "sqlite-store")]
        if sqlite {
            return block_on(crate::hand_over::bind_receiving_sqlite(
                service.signer_env_factory(),
                store_dir.clone(),
                key_vault.boxed(),
                vault.boxed(),
                call,
            ));
        }
        block_on(bind_receiving(
            |handle| service.signer_env(handle),
            store.boxed(),
            vault.boxed(),
            call,
        ))
    });
    if resume {
        let interrupting = take_over.clone();
        on_thread("set-up", SET_UP_STACK, move || {
            losing.lose_next_identity_answer();
            assert!(matches!(
                interrupting(false),
                Err(TakeOverError::Failed { .. })
            ));
            // As a host whose take-over failed: its signers are shut down before it goes on.
            #[cfg(feature = "sqlite-store")]
            if sqlite {
                block_on(crate::shutdown_sqlite_signers(shutting)).unwrap();
            }
        });
    }
    let new = on_thread(name, stack, move || take_over(resume).unwrap());
    on_thread("set-up", SET_UP_STACK, move || {
        assert_eq!(new.status().unwrap(), SignerStatus::Signing);
        block_on(new.shutdown()).unwrap();
        drop(old);
    });
    Some(())
}

#[cfg(not(feature = "test-fixtures"))]
fn take_over_probe(_: &str, _: usize) -> Option<()> {
    None
}

/// Whether the probe `name` ends well on a thread of `stack` bytes, run in a child process of
/// this test binary; else the child's last words, which name the thread that overflowed.
fn passes(name: &str, stack: usize) -> Result<(), String> {
    let probe_test = format!("{}::test_caller_stack_probe", module_path_in_crate());
    passes_in(&probe_test, name, stack)
}

/// As [`passes`], with the child running the test `probe_test`.
fn passes_in(probe_test: &str, name: &str, stack: usize) -> Result<(), String> {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", probe_test, "--test-threads=1"])
        .env(PROBE, format!("{name}={stack}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > until {
            let _ = child.kill();
            break child.wait().unwrap();
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let read = |stream: Option<&mut dyn std::io::Read>| {
        let mut said = String::new();
        if let Some(stream) = stream {
            let _ = stream.read_to_string(&mut said);
        }
        said
    };
    let out = read(
        child
            .stdout
            .as_mut()
            .map(|out| out as &mut dyn std::io::Read),
    );
    let err = read(
        child
            .stderr
            .as_mut()
            .map(|err| err as &mut dyn std::io::Read),
    );
    if status.success() {
        // A filter that matched no test would pass too: the child must have run the probe.
        return if out.contains("1 passed; 0 failed") {
            Ok(())
        } else {
            Err(format!("the probe test didn't run: {out}"))
        };
    }
    // An overflow aborts the child, and only its stderr says so; a panic is in the output
    // the test harness kept, after the line that names where it happened.
    let mut lines: Vec<&str> = err.lines().filter(|line| !line.is_empty()).collect();
    if let Some(at) = out.lines().position(|line| line.contains("panicked at")) {
        lines.extend(out.lines().skip(at).take(4));
    }
    let last = &lines[lines.len().saturating_sub(4)..];
    Err(format!("{status}: {}", last.join(" / ")))
}

/// This module's path inside the test binary, as the test filter takes it.
fn module_path_in_crate() -> &'static str {
    let path = module_path!();
    path.split_once("::").map_or(path, |(_, inner)| inner)
}

/// What a child process runs: the probe its parent named, and nothing in a plain run.
#[test]
#[ignore = "run by the other tests of this module, in a child process"]
fn test_caller_stack_probe() {
    let Ok(asked) = std::env::var(PROBE) else {
        return;
    };
    let (name, stack) = asked.split_once('=').unwrap();
    let stack: usize = stack.parse().unwrap();
    probe(name, stack).unwrap_or_else(|| panic!("no probe {name}"));
}

#[test]
fn test_caller_stack_host_store_lifecycle_fits_a_swift_worker() {
    let passed = passes("host_store_lifecycle", SWIFT_WORKER_STACK);
    assert_eq!(
        passed,
        Ok(()),
        "a host store's lifecycle overflows a {} KiB caller thread",
        SWIFT_WORKER_STACK / 1024
    );
}

#[cfg(feature = "sqlite-store")]
#[test]
fn test_caller_stack_sqlite_lifecycle_fits_a_swift_worker() {
    let passed = passes("sqlite_lifecycle", SWIFT_WORKER_STACK);
    assert_eq!(
        passed,
        Ok(()),
        "the built-in store's lifecycle overflows a {} KiB caller thread",
        SWIFT_WORKER_STACK / 1024
    );
}

#[test]
fn test_caller_stack_each_export_fits_the_guard() {
    let overflowed: Vec<String> = exports()
        .into_iter()
        .filter_map(|name| {
            passes(name, GUARDED_STACK)
                .err()
                .map(|said| format!("{name}: {said}"))
        })
        .collect();
    assert!(
        overflowed.is_empty(),
        "exports that don't end on a {} KiB caller thread:\n{}",
        GUARDED_STACK / 1024,
        overflowed.join("\n")
    );
}

#[test]
fn test_caller_stack_probe_reports_an_overflow() {
    // The failure path: a probe that needs more stack than its thread has fails as an
    // overflow of the thread named after it, and the test run itself goes on.
    let said = passes("deeper_than_its_thread", GUARDED_STACK).unwrap_err();
    assert!(said.contains("caller deeper_than_its_thread"), "{said}");
}

#[test]
fn test_caller_stack_probe_that_never_ran_fails() {
    // A child whose filter names no test exits well without running a probe: that is no pass.
    let said = passes_in("no_such_test", "create_keyring", GUARDED_STACK).unwrap_err();
    assert!(said.contains("didn't run"), "{said}");
}
