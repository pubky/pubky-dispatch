//! The look-ups of the names of other people's servers, on threads of their own.
//!
//! The system's look-up can't be stopped: one that gets no answer keeps its thread for as long as
//! the system tries, whoever still waits for it. On the runtime's threads for blocking calls,
//! which the app's store uses too, enough such names would stop everything. So these look-ups
//! have a fixed number of threads, one for each name whoever waits for it, and a request that is
//! given up leaves its look-up behind without holding anything else.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures_util::FutureExt;
use futures_util::future::Shared;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

/// How many names are looked up at the same time. Android answers at most 256 look-ups of one app
/// at once and fails the others, and the rest of the app needs some too.
const THREADS: usize = 128;

/// How many of them names whose last look-up failed may use: a quarter is always left to others.
const THREADS_FOR_FAILED: usize = THREADS / 4 * 3;

type Find = dyn Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync;
type Found = Result<Vec<SocketAddr>, (io::ErrorKind, String)>;
type Answer = Shared<oneshot::Receiver<Found>>;

/// The look-ups under way.
#[derive(Clone)]
pub(super) struct Names(Arc<Inner>);

struct Inner {
    find: Box<Find>,
    threads: Arc<Semaphore>,
    for_failed: Arc<Semaphore>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The names a thread looks up now, for as long as it does.
    open: HashMap<String, Answer>,
    /// The names whose last look-up failed.
    failed: HashSet<String>,
}

async fn thread_of(threads: &Arc<Semaphore>) -> io::Result<OwnedSemaphorePermit> {
    let thread = Arc::clone(threads).acquire_owned().await;
    thread.map_err(io::Error::other)
}

impl Names {
    /// Look-ups by the system.
    pub(super) fn of_system() -> Self {
        Self::by(|host| Ok((host, 0).to_socket_addrs()?.collect()))
    }

    pub(super) fn by(
        find: impl Fn(&str) -> io::Result<Vec<SocketAddr>> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            find: Box::new(find),
            threads: Arc::new(Semaphore::new(THREADS)),
            for_failed: Arc::new(Semaphore::new(THREADS_FOR_FAILED)),
            state: Mutex::default(),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The addresses of `host`, by the look-up under way for it if there is one. Without a free
    /// thread it waits for one, first come first served.
    pub(super) async fn look_up(&self, host: &str) -> io::Result<Vec<SocketAddr>> {
        let (open, failed) = {
            let state = self.state();
            (state.open.get(host).cloned(), state.failed.contains(host))
        };
        let answer = match open {
            Some(answer) => answer,
            None => {
                let mut for_failed = None;
                if failed {
                    for_failed = Some(thread_of(&self.0.for_failed).await?);
                }
                let thread = thread_of(&self.0.threads).await?;
                self.begin(host, (thread, for_failed))?
            }
        };
        let found = answer.await.map_err(io::Error::other)?;
        found.map_err(|(kind, text)| io::Error::new(kind, text))
    }

    /// Look `host` up on a new thread, which keeps `held` until the system is done with it. If
    /// somebody else's look-up began meanwhile, that one serves both.
    fn begin(
        &self,
        host: &str,
        held: (OwnedSemaphorePermit, Option<OwnedSemaphorePermit>),
    ) -> io::Result<Answer> {
        let mut state = self.state();
        if let Some(answer) = state.open.get(host) {
            return Ok(answer.clone());
        }
        let (send, answer) = oneshot::channel();
        let (names, name) = (self.clone(), host.to_owned());
        let look_up = move || {
            let found = (names.0.find)(&name);
            let mut state = names.state();
            state.open.remove(&name);
            if found.is_ok() {
                state.failed.remove(&name);
            } else {
                state.failed.insert(name);
            }
            drop(state);
            drop(held);
            // Nobody may wait for it any more.
            let _ = send.send(found.map_err(|error| (error.kind(), error.to_string())));
        };
        std::thread::Builder::new()
            .name("dispatch-names".into())
            .spawn(look_up)?;
        let answer = answer.shared();
        state.open.insert(host.to_owned(), answer.clone());
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Condvar;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::future::join_all;

    /// A resolver whose names that begin with `silent` don't come back until they are let go, and
    /// fail while `fails` is set.
    #[derive(Default)]
    struct Resolver {
        under_way: AtomicUsize,
        most: AtomicUsize,
        asked: Mutex<Vec<String>>,
        fails: Mutex<bool>,
        let_go: Mutex<HashSet<String>>,
        changed: Condvar,
    }

    impl Resolver {
        fn names(self: &Arc<Self>) -> Names {
            let resolver = Arc::clone(self);
            Names::by(move |host| resolver.find(host))
        }

        fn find(&self, host: &str) -> io::Result<Vec<SocketAddr>> {
            let now = self.under_way.fetch_add(1, Ordering::SeqCst) + 1;
            self.most.fetch_max(now, Ordering::SeqCst);
            self.asked.lock().unwrap().push(host.to_owned());
            if *self.fails.lock().unwrap() {
                self.under_way.fetch_sub(1, Ordering::SeqCst);
                return Err(io::Error::other("no such name"));
            }
            let is_held = |let_go: &mut HashSet<String>| {
                host.starts_with("silent") && !let_go.contains(host) && !let_go.contains("all")
            };
            let let_go = self.let_go.lock().unwrap();
            drop(self.changed.wait_while(let_go, is_held).unwrap());
            self.under_way.fetch_sub(1, Ordering::SeqCst);
            Ok(vec![SocketAddr::from(([192, 0, 2, 1], 0))])
        }

        fn let_go(&self, host: &str) {
            self.let_go.lock().unwrap().insert(host.to_owned());
            self.changed.notify_all();
        }

        async fn until_under_way(&self, count: usize) {
            while self.under_way.load(Ordering::SeqCst) != count {
                tokio::task::yield_now().await;
            }
        }
    }

    /// Ask for `count` names, each in a task of its own.
    fn ask(names: &Names, count: usize) -> Vec<tokio::task::JoinHandle<io::Result<()>>> {
        let ask = |n| {
            let names = names.clone();
            tokio::spawn(async move { names.look_up(&format!("silent-{n}")).await.map(drop) })
        };
        (0..count).map(ask).collect()
    }

    /// Eight times as many names that never come back as there are threads. While they are known
    /// as failed, a name that is new is looked up at once.
    #[tokio::test]
    async fn test_names_known_as_failed_leave_threads_to_others() {
        let resolver = Arc::new(Resolver::default());
        let names = resolver.names();
        *resolver.fails.lock().unwrap() = true;
        for asked in ask(&names, 8 * THREADS) {
            assert!(asked.await.unwrap().is_err());
        }
        *resolver.fails.lock().unwrap() = false;
        resolver.most.store(0, Ordering::SeqCst);

        let silent = ask(&names, 8 * THREADS);
        resolver.until_under_way(THREADS_FOR_FAILED).await;
        for n in 0..3 * THREADS {
            names.look_up(&format!("healthy-{n}")).await.unwrap();
        }
        let most = resolver.most.load(Ordering::SeqCst);
        assert!(most <= THREADS_FOR_FAILED + 1, "{most}");

        // Once they answer they are as good as others.
        resolver.let_go("all");
        for asked in silent {
            asked.await.unwrap().unwrap();
        }
        assert!(names.state().failed.is_empty() && names.state().open.is_empty());
    }

    /// Names that never come back and weren't known for it hold all threads and no more. The next
    /// name waits until one comes back, in the order they were asked for.
    #[tokio::test]
    async fn test_names_never_take_more_threads_than_there_are() {
        let resolver = Arc::new(Resolver::default());
        let names = resolver.names();
        let silent = ask(&names, THREADS);
        resolver.until_under_way(THREADS).await;

        let mut healthy = Box::pin(names.look_up("healthy"));
        for _ in 0..100 {
            assert!(healthy.as_mut().now_or_never().is_none());
            tokio::task::yield_now().await;
        }
        // Whoever asked gives up: the threads go on, and are still counted.
        silent.iter().for_each(tokio::task::JoinHandle::abort);
        assert!(healthy.as_mut().now_or_never().is_none());
        assert_eq!(names.0.threads.available_permits(), 0);

        resolver.let_go("silent-7");
        healthy.await.unwrap();
        assert_eq!(resolver.most.load(Ordering::SeqCst), THREADS);
        resolver.let_go("all");
        resolver.until_under_way(0).await;
    }

    /// All who want the same name share one look-up, also one that nobody waited for any more.
    #[tokio::test]
    async fn test_names_look_up_each_name_once_at_a_time() {
        let resolver = Arc::new(Resolver::default());
        let names = resolver.names();
        let first = ask(&names, 1).remove(0);
        resolver.until_under_way(1).await;
        first.abort();
        let mut others = Box::pin(join_all((0..1_000).map(|_| names.look_up("silent-0"))));
        assert!(others.as_mut().now_or_never().is_none());
        resolver.let_go("silent-0");
        assert!(others.await.iter().all(Result::is_ok));
        assert_eq!(*resolver.asked.lock().unwrap(), ["silent-0"]);
        assert_eq!(names.0.threads.available_permits(), THREADS);
    }
}
