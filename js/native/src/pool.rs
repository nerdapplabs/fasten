//! The threads store calls run on. A call blocks its thread for as long as
//! the database takes, so a thread is started whenever every thread is busy,
//! up to `MAX_THREADS`; an idle thread ends after `IDLE`.

use std::collections::VecDeque;
use std::sync::{Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::Duration;

/// Called with `true` on a pool thread, or with `false` at once when no
/// thread can run it, so it can still settle its promise.
pub type Work = Box<dyn FnOnce(bool) + Send>;

const MAX_THREADS: usize = 256;
const IDLE: Duration = Duration::from_secs(30);

struct State {
    queue: VecDeque<Work>,
    idle: usize,
    threads: usize,
}

struct Pool {
    state: Mutex<State>,
    ready: Condvar,
}

fn pool() -> &'static Pool {
    static POOL: OnceLock<Pool> = OnceLock::new();
    POOL.get_or_init(|| Pool {
        state: Mutex::new(State { queue: VecDeque::new(), idle: 0, threads: 0 }),
        ready: Condvar::new(),
    })
}

fn lock(p: &Pool) -> MutexGuard<'_, State> {
    p.state.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn submit(work: Work) {
    let p = pool();
    let mut s = lock(p);
    s.queue.push_back(work);
    // A woken thread stays counted as idle until it takes the lock, so more
    // queued work than idle threads means one more thread is needed.
    if s.queue.len() > s.idle && s.threads < MAX_THREADS {
        s.threads += 1;
        if thread::Builder::new().name("fasten-core".into()).spawn(|| run(pool())).is_err() {
            s.threads -= 1;
            if s.threads == 0 {
                let stranded: Vec<Work> = s.queue.drain(..).collect();
                drop(s);
                for w in stranded {
                    w(false);
                }
                return;
            }
        }
    }
    p.ready.notify_one();
}

fn run(p: &'static Pool) {
    let mut s = lock(p);
    loop {
        if let Some(work) = s.queue.pop_front() {
            drop(s);
            work(true);
            s = lock(p);
            continue;
        }
        s.idle += 1;
        let (guard, wait) = p.ready.wait_timeout(s, IDLE).unwrap_or_else(PoisonError::into_inner);
        s = guard;
        s.idle -= 1;
        if wait.timed_out() && s.queue.is_empty() {
            s.threads -= 1;
            return;
        }
    }
}
