//! A process forked while other threads are inside queue calls can open a
//! queue of its own: the child does not inherit the queue table locked.
#![cfg(unix)]

use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fasten_core::drainer::DrainerConfig;
use fasten_core::queue::{lookup, Backing, Queue, QueueConfig};

extern "C" {
    fn fork() -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    fn kill(pid: c_int, sig: c_int) -> c_int;
    fn _exit(code: c_int) -> !;
}

const WNOHANG: c_int = 1;
const SIGKILL: c_int = 9;

fn config() -> QueueConfig {
    QueueConfig { drainer: DrainerConfig::default(), notify_stored: false }
}

#[test]
fn a_child_forked_mid_lookup_opens_a_queue() {
    let q = Queue::open(Backing::Pull, config(), None).unwrap();
    let id = q.id();
    let stop = Arc::new(AtomicBool::new(false));
    let spinners: Vec<_> = (0..4)
        .map(|_| {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    let _ = lookup(id);
                }
            })
        })
        .collect();
    let mut hung = 0;
    for _ in 0..200 {
        // SAFETY: the child only opens a queue and exits without unwinding.
        let pid = unsafe { fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let code = c_int::from(Queue::open(Backing::Pull, config(), None).is_err());
            unsafe { _exit(code) }
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut status: c_int = 0;
        loop {
            // SAFETY: pid is this process's child.
            let done = unsafe { waitpid(pid, &mut status, WNOHANG) };
            if done == pid {
                assert_eq!(status, 0, "child exited with status {status}");
                break;
            }
            if Instant::now() > deadline {
                unsafe {
                    kill(pid, SIGKILL);
                    waitpid(pid, &mut status, 0);
                }
                hung += 1;
                break;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }
    stop.store(true, Ordering::Relaxed);
    for t in spinners {
        t.join().unwrap();
    }
    assert_eq!(hung, 0, "{hung} of 200 forked children hung opening a queue");
}
