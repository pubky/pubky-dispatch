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
    HomeserverFailure, HostHomeserver, HostSecret, HostVault, SignerEnvironment, TransportOptions,
    UserConfirmation, VaultAddOutcome, VaultFailure, create_keyring, open_keyring, protocol,
    release_owed_locks, shutdown_signers,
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
    let host = Host::new();
    let env = host.env.clone();
    let (vault, store) = (host.vault.clone(), host.store.clone());
    let set_up = |call: Box<dyn FnOnce() + Send>| on_thread("set-up", SET_UP_STACK, call);
    let measured = |call: Box<dyn FnOnce() + Send>| on_thread(name, stack, call);
    match name {
        "deeper_than_its_thread" => measured(Box::new(|| {
            let frame = std::hint::black_box([1u8; 2 * GUARDED_STACK]);
            assert_eq!(frame[std::hint::black_box(0)], 1);
        })),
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
            drop(block_on(signer.shutdown()));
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
                drop(block_on(signer.shutdown()));
            }));
        }
        "restore_signer" => measured(Box::new(move || {
            let restore = env.restore_signer(
                vault.boxed(),
                store.boxed(),
                UserConfirmation::ShownAndConfirmed,
            );
            drop(block_on(restore));
        })),
        "survey_key_recovery_new" => measured(Box::new(move || {
            drop(block_on(env.survey_key_recovery_new(
                vault.boxed(),
                store.boxed(),
                None,
            )));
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
            let _ = create.as_mut().poll(&mut Context::from_waker(waker));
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
                    drop(block_on(surveying.survey_key_recovery_new(
                        id.boxed(),
                        fresh.boxed(),
                        None,
                    )));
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
            restore_from_backup(stack, false);
        }
        #[cfg(feature = "test-fixtures")]
        "restore_signer_from_backup" => restore_from_backup(stack, false),
        _ => return sqlite_probe(name, &host, stack),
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
            drop(block_on(signer.shutdown()));
        })),
        "open_signer_sqlite" => {
            created();
            measured(Box::new(move || {
                let open = env.open_signer_sqlite(vault.boxed(), store_dir, key_vault.boxed());
                let signer = block_on(open).unwrap();
                drop(block_on(signer.shutdown()));
            }));
        }
        "restore_signer_sqlite" => measured(Box::new(move || {
            drop(block_on(env.restore_signer_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                UserConfirmation::ShownAndConfirmed,
            )));
        })),
        "restore_signer_over_unusable_sqlite" => measured(Box::new(move || {
            drop(block_on(env.restore_signer_over_unusable_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                RecordsDiscardedConfirmation::ShownAndConfirmed,
            )));
        })),
        "survey_key_recovery_new_sqlite" => measured(Box::new(move || {
            drop(block_on(env.survey_key_recovery_new_sqlite(
                vault.boxed(),
                store_dir,
                key_vault.boxed(),
                None,
            )));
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
                    drop(block_on(fresh.env.survey_key_recovery_new_sqlite(
                        fresh.vault.boxed(),
                        fresh.store_dir.clone(),
                        fresh.key_vault.boxed(),
                        None,
                    )));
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
            restore_from_backup(stack, true);
        }
        #[cfg(feature = "test-fixtures")]
        "restore_signer_sqlite_from_backup" => restore_from_backup(stack, true),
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
        "survey_key_recovery_new",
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
            "survey_key_recovery_new_sqlite",
            "shutdown_sqlite_signers",
            "checkpoint_sqlite_store",
        ]);
    }
    if cfg!(feature = "test-fixtures") {
        names.push("restore_signer_from_backup");
        if cfg!(feature = "sqlite-store") {
            names.push("restore_signer_sqlite_from_backup");
        }
    }
    names
}

/// A restore from the signer backup that succeeds, on a thread of `stack` bytes: a signing
/// install backs itself up through the scripted service, out of the measure, and the signer
/// is restored onto a new store, the built-in one with `on_sqlite`.
#[cfg(feature = "test-fixtures")]
fn restore_from_backup(stack: usize, on_sqlite: bool) {
    protocol::sample().unwrap();
    let vault = Vault::seeded();
    let home = Box::new(Arc::new(Home::default()));
    let service = crate::FixtureService::new(vec![0x42; 32], home).unwrap();
    let (enrolling, id) = (service.clone(), vault.clone());
    on_thread("set-up", SET_UP_STACK, move || {
        let create =
            enrolling.create_signer(id.boxed(), MemoryHost::default().boxed(), ORIGIN.into());
        let signer = block_on(create).unwrap();
        block_on(signer.resume()).unwrap();
        block_on(signer.shutdown()).unwrap();
    });
    let confirmed = UserConfirmation::ShownAndConfirmed;
    if !on_sqlite {
        on_thread("restore_signer_from_backup", stack, move || {
            let restore =
                service.restore_signer(vault.boxed(), MemoryHost::default().boxed(), confirmed);
            let restored = block_on(restore).unwrap();
            assert_eq!(restored.status().unwrap(), crate::SignerStatus::Signing);
            block_on(restored.shutdown()).unwrap();
        });
        return;
    }
    #[cfg(feature = "sqlite-store")]
    {
        let dir = tempfile::tempdir().unwrap();
        let store_dir = dir.path().join("restored").to_string_lossy().into_owned();
        on_thread("restore_signer_sqlite_from_backup", stack, move || {
            // What `restore_signer_sqlite` runs, in the scripted service's environment.
            let restore = crate::sqlite_store::bind_signer_sqlite(
                service.signer_env_factory(),
                store_dir,
                Vault::default().boxed(),
                vault.boxed(),
                crate::restore::restore_new(confirmed),
            );
            let restored = block_on(restore).unwrap();
            assert_eq!(restored.status().unwrap(), crate::SignerStatus::Signing);
            block_on(restored.shutdown()).unwrap();
        });
    }
}

/// Whether the probe `name` ends well on a thread of `stack` bytes, run in a child process of
/// this test binary; else the child's last words, which name the thread that overflowed.
fn passes(name: &str, stack: usize) -> Result<(), String> {
    let probe_test = format!("{}::test_caller_stack_probe", module_path_in_crate());
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", &probe_test, "--test-threads=1"])
        .env(PROBE, format!("{name}={stack}"))
        .stdout(Stdio::null())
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
    if status.success() {
        return Ok(());
    }
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = std::io::Read::read_to_string(&mut stderr, &mut said);
    }
    let lines: Vec<&str> = said.lines().filter(|line| !line.is_empty()).collect();
    let last = &lines[lines.len().saturating_sub(2)..];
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
