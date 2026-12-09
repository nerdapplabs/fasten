//! A process forked while other threads are inside queue calls can open a
//! queue of its own: the child does not inherit the queue table locked. The
//! queues it inherits refuse every call, so a row is never queued where no
//! drain thread takes it.
#![cfg(unix)]

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use fasten_core::drainer::DrainerConfig;
use fasten_core::error::Error;
use fasten_core::queue::{lookup, Backing, Item, Queue, QueueConfig, Settle, Submitted};
use fasten_core::row::Row;
use fasten_core::FastenErrorCode;

extern "C" {
    fn fasten_queue_open_pull(config_json: *const c_char, replaces_id: u64, out_id: *mut u64, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_submit(id: u64, row_json: *const c_char, out_result_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_next(id: u64, timeout_ms: u64, out_item_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_settle(id: u64, token: u64, result_json: *const c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_flush(id: u64, timeout_ms: u64, out_fully_drained: *mut c_int, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_stats_json(id: u64, out_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
    fn fasten_queue_close(id: u64, timeout_ms: u64, out_report_json: *mut *mut c_char, out_err: *mut *mut c_char) -> FastenErrorCode;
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

fn row_json(id: &str) -> String {
    serde_json::to_string(&Row { id: id.into(), ..Row::default() }).unwrap()
}

/// Waits for `pid`, killing it after 10 s; its exit code, or -1 if it hung
/// or a signal ended it.
fn exit_code(pid: c_int) -> c_int {
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut status: c_int = 0;
    loop {
        // SAFETY: pid is this process's child.
        if unsafe { waitpid(pid, &mut status, WNOHANG) } == pid {
            return if status & 0x7f == 0 { (status >> 8) & 0xff } else { -1 };
        }
        if Instant::now() > deadline {
            unsafe {
                kill(pid, SIGKILL);
                waitpid(pid, &mut status, 0);
            }
            return -1;
        }
        thread::sleep(Duration::from_millis(1));
    }
}

/// Each check the child makes on the queue it inherited; the child exits
/// with the number of the first that fails.
fn child_checks(q: &Queue) -> c_int {
    let id = q.id();
    let row = CString::new(row_json("evt-child")).unwrap();
    let stopped = |rc: FastenErrorCode| rc == FastenErrorCode::ErrDrainerStopped;
    let mut out: *mut c_char = null_mut();
    let mut drained: c_int = 0;
    let mut new_id = 0u64;
    let ok = CString::new(r#"{"ok":true}"#).unwrap();
    // SAFETY: valid pointers; strings set on success are leaked, the child exits.
    let checks: [bool; 12] = unsafe {
        [
            matches!(q.submit(&row_json("evt-child")), Err(Error::DrainerStopped)),
            matches!(q.next(Duration::from_millis(50)), Err(Error::DrainerStopped)),
            matches!(q.settle(1, serde_json::from_str::<Settle>(r#"{"ok":true}"#).unwrap()), Err(Error::DrainerStopped)),
            !q.flush(Duration::from_millis(50)) && matches!(q.stats_json(), Err(Error::DrainerStopped)),
            matches!(lookup(id), Err(Error::DrainerStopped)),
            stopped(fasten_queue_submit(id, row.as_ptr(), &mut out, null_mut())),
            stopped(fasten_queue_next(id, 50, &mut out, null_mut())),
            stopped(fasten_queue_settle(id, 1, ok.as_ptr(), null_mut())),
            stopped(fasten_queue_flush(id, 50, &mut drained, null_mut())),
            stopped(fasten_queue_stats_json(id, &mut out, null_mut())),
            stopped(fasten_queue_close(id, 50, &mut out, null_mut())),
            fasten_queue_open_pull(std::ptr::null(), id, &mut new_id, null_mut()) == FastenErrorCode::Ok
                && new_id != id
                && fasten_queue_submit(new_id, row.as_ptr(), &mut out, null_mut()) == FastenErrorCode::Ok
                && fasten_queue_next(new_id, 2000, &mut out, null_mut()) == FastenErrorCode::Ok
                && std::ffi::CStr::from_ptr(out).to_str().unwrap().contains("\"insert\""),
        ]
    };
    checks.iter().position(|ok| !ok).map_or(0, |i| c_int::try_from(i + 1).unwrap())
}

#[test]
fn a_child_refuses_the_queues_it_inherits_and_the_parent_keeps_them() {
    let q = Queue::open(Backing::Pull, config(), None).unwrap();
    // SAFETY: the child only makes queue calls and exits without unwinding.
    let pid = unsafe { fork() };
    assert!(pid >= 0, "fork failed");
    if pid == 0 {
        let code = child_checks(&q);
        unsafe { _exit(code) }
    }
    assert_eq!(exit_code(pid), 0, "the child's check of that number failed (-1: it hung or crashed)");
    assert_eq!(q.submit(&row_json("evt-parent")).unwrap(), Submitted::Queued);
    match q.next(Duration::from_secs(2)).unwrap() {
        Item::Insert { row, .. } => assert!(row.contains("evt-parent"), "{row}"),
        other => panic!("expected the parent's insert, got {other:?}"),
    }
}
