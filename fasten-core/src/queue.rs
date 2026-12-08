//! Audit queues addressed by id (spec/drainer-conformance.md §11).
//!
//! A queue is a [`Drainer`] over either a fasten-core store or a store in
//! the host language that the host drives itself (pull mode). Nothing in a
//! queue calls into the host: sys events, stored rows and, in pull mode,
//! the inserts to perform wait in the queue's outbox until the host's pump
//! thread takes them with [`Queue::next`].
//!
//! Queues live in a process-wide table keyed by a `u64` id that is never
//! reused. A call looks its queue up and holds it for the call, so a close
//! on another thread never frees what a call is using.

use std::collections::{HashMap, VecDeque};
use std::panic;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::{self, ThreadId};
use std::time::{Duration, Instant};

use crate::drainer::{
    error_type, sqlstate_rejects_row, sys_line, Drainer, DrainerConfig, DrainerHooks, LateStored, Offer, OnFull,
    QueueStats, StopReport, StoredRow, SysLog,
};
use crate::error::Error;
use crate::row::Row;
use crate::store::{Filter, Store};

/// Sys events and stored-row notices an outbox holds before it drops the
/// oldest, so a pump that stops pulling costs bounded memory.
const OUTBOX_LIMIT: usize = 10_000;

/// How long a replaced queue may take to drain before it is closed, and how
/// long that close may take (spec §10).
const RETIRE_FLUSH: Duration = Duration::from_secs(5);
const RETIRE_CLOSE: Duration = Duration::from_secs(2);

/// How often a closed queue's pump checks for the drain thread's exit.
const EXIT_POLL: Duration = Duration::from_millis(10);

/// The longest any queue call waits, so a deadline never overflows.
pub const MAX_WAIT: Duration = Duration::from_secs(30 * 24 * 3600);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Where a queue's rows go.
pub enum Backing {
    /// A fasten-core store. `returns_rows` is false for a callback store,
    /// which holds no rows to return.
    Core { store: Arc<dyn Store>, returns_rows: bool },
    /// The host's own store: each insert is handed to the host's pump.
    Pull,
}

#[derive(Debug, Clone)]
pub struct QueueConfig {
    pub drainer: DrainerConfig,
    /// Hand each row the drainer stores back as a `stored` item. Core
    /// stores that return rows only.
    pub notify_stored: bool,
}

/// What [`Queue::next`] hands the pump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Item {
    /// Insert `row` (wire JSON) into the host store, then settle `token`.
    /// Goes out ahead of sys and stored items.
    Insert { token: u64, row: String },
    /// A sys event line to log.
    Sys(String),
    /// A row the drainer stored, as stored (wire JSON).
    Stored(String),
    Timeout,
    /// The queue is closed and nothing is left to take; its id is gone.
    Closed,
}

impl Item {
    pub fn to_json(&self) -> String {
        match self {
            Item::Insert { token, row } => format!(r#"{{"kind":"insert","token":{token},"row":{row}}}"#),
            Item::Sys(line) => format!(r#"{{"kind":"sys","line":{line}}}"#),
            Item::Stored(row) => format!(r#"{{"kind":"stored","row":{row}}}"#),
            Item::Timeout => r#"{"kind":"timeout"}"#.to_owned(),
            Item::Closed => r#"{"kind":"closed"}"#.to_owned(),
        }
    }
}

/// What [`Queue::submit`] did with a row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Queued,
    /// Refused and stored inline; the row as stored (wire JSON).
    Stored(String),
    /// Refused, and the inline store failed too.
    Failed { error_type: String },
    /// Refused, in pull mode: the caller stores the row and settles `token`.
    Insert { token: u64 },
}

impl Submitted {
    pub fn to_json(&self) -> String {
        match self {
            Submitted::Queued => r#"{"queued":true}"#.to_owned(),
            Submitted::Stored(row) => format!(r#"{{"queued":false,"stored":true,"row":{row}}}"#),
            Submitted::Failed { error_type } => serde_json::json!({
                "queued": false, "stored": false, "error_type": error_type,
            })
            .to_string(),
            Submitted::Insert { token } => format!(r#"{{"queued":false,"insert_token":{token}}}"#),
        }
    }
}

/// The outcome of a host insert, as `fasten_queue_settle` takes it. Keys
/// it does not know are ignored, so a host may add its own.
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct Settle {
    pub ok: bool,
    /// The row as stored. Not read: the host writes its own sealed line.
    #[serde(default)]
    pub row: Option<serde_json::Value>,
    #[serde(default)]
    pub error_type: Option<String>,
    #[serde(default)]
    pub sqlstate: Option<String>,
    #[serde(default)]
    pub sqlite_code: Option<i64>,
    /// The store refused the row itself, as its own error type says.
    #[serde(default)]
    pub rejected: bool,
    /// Not recorded: a driver message can quote row values (spec §4).
    #[serde(default)]
    pub message: Option<String>,
}

impl Settle {
    /// The outcome recorded for a settle that could not be read: a store
    /// error, so the drainer retries the row instead of waiting forever.
    pub fn unreadable() -> Settle {
        Settle { ok: false, error_type: Some("SettleUnreadable".into()), ..Settle::default() }
    }

    /// Whether retrying cannot store the row (spec §3).
    pub fn rejects_row(&self) -> bool {
        self.rejected
            || self.sqlstate.as_deref().is_some_and(sqlstate_rejects_row)
            || self.sqlite_code.is_some_and(sqlite_code_rejects_row)
    }

    fn type_name(&self) -> String {
        match self.error_type.as_deref() {
            Some(t) if !t.is_empty() => t.to_owned(),
            _ if self.rejects_row() => "RowRejected".to_owned(),
            _ => "Store".to_owned(),
        }
    }

    fn into_result(self) -> Result<(), Error> {
        if self.ok {
            return Ok(());
        }
        let t = self.type_name();
        Err(if self.rejects_row() { Error::RowRejected(t) } else { Error::Store(t) })
    }
}

/// `SQLite`'s primary result codes 19 (`SQLITE_CONSTRAINT`) and 20
/// (`SQLITE_MISMATCH`), with their extended codes.
pub fn sqlite_code_rejects_row(code: i64) -> bool {
    matches!(code & 0xff, 19 | 20)
}

/// The insert handed to the pump and not yet settled.
struct Attempt {
    token: u64,
    row_id: String,
    delivered: bool,
    result: Option<Result<(), Error>>,
}

#[derive(Default)]
struct Inner {
    /// Sys and stored items, oldest first.
    items: VecDeque<Item>,
    /// The insert waiting for the pump, as (token, row); the drainer has
    /// at most one, and it goes out ahead of `items`.
    insert: Option<(u64, String)>,
    dropped: u64,
    dropped_total: u64,
    next_token: u64,
    attempt: Option<Attempt>,
    /// Delivered inserts a bounded close gave up on, by token: the row id.
    late: HashMap<u64, String>,
    /// Inline inserts a refused submit handed back, by token: the row id.
    inline: HashMap<u64, String>,
    /// A bounded close gave up: inserts fail without reaching the pump.
    abandoned: bool,
    /// The queue's close has finished.
    closed: bool,
    /// The pump has been handed `Closed`.
    done: bool,
    pump: Option<ThreadId>,
}

impl Inner {
    fn push(&mut self, item: Item) {
        if self.items.len() >= OUTBOX_LIMIT {
            self.items.pop_front();
            self.dropped += 1;
            self.dropped_total += 1;
        }
        self.items.push_back(item);
    }

    fn issue(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn drained(&self) -> bool {
        self.closed && self.items.is_empty() && self.insert.is_none() && self.dropped == 0 && self.attempt.is_none()
            && self.late.is_empty() && self.inline.is_empty()
    }
}

/// A queue's outbox and pull-mode state, behind one lock. Never held while
/// calling into the drainer.
#[derive(Default)]
struct Shared {
    m: Mutex<Inner>,
    cv: Condvar,
    pumping: AtomicBool,
}

impl Shared {
    fn sys(&self, level: &str, event: &str, fields: &serde_json::Value) {
        self.push(Item::Sys(sys_line(level, event, fields)));
    }

    fn push(&self, item: Item) {
        lock(&self.m).push(item);
        self.cv.notify_all();
    }

    fn recovered(&self, row_id: &str) {
        self.sys("info", "audit_drain_recovered_at_stop", &serde_json::json!({ "row_ids": [row_id] }));
    }

    /// Fail the insert in flight and every later one without the pump. One
    /// the pump holds is settled late, and a late success is reported as
    /// recovered.
    fn abandon(&self) {
        let mut g = lock(&self.m);
        g.abandoned = true;
        let mut late = None;
        let mut undelivered = None;
        if let Some(a) = g.attempt.as_mut() {
            if a.result.is_none() {
                a.result = Some(Err(Error::Store("stop_timeout".into())));
                if a.delivered {
                    late = Some((a.token, a.row_id.clone()));
                } else {
                    undelivered = Some(a.token);
                }
            }
        }
        if let Some((token, id)) = late {
            g.late.insert(token, id);
        }
        if undelivered.is_some() && g.insert.as_ref().map(|(t, _)| *t) == undelivered {
            g.insert = None;
        }
        drop(g);
        self.cv.notify_all();
    }
}

/// The drainer's store in pull mode: each insert waits for the pump.
struct PullStore(Arc<Shared>);

impl PullStore {
    fn attempt(&self, row: &Row, detail: &str) -> Result<(), Error> {
        let json = crate::ffi::row_with_detail(row, detail)?;
        let shared = &self.0;
        let mut g = lock(&shared.m);
        if g.abandoned {
            return Err(Error::Store("stop_timeout".into()));
        }
        let token = g.issue();
        g.attempt = Some(Attempt { token, row_id: row.id.clone(), delivered: false, result: None });
        g.insert = Some((token, json));
        shared.cv.notify_all();
        loop {
            if let Some(r) = g.attempt.as_mut().and_then(|a| a.result.take()) {
                g.attempt = None;
                drop(g);
                shared.cv.notify_all();
                return r;
            }
            g = shared.cv.wait(g).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

impl Store for PullStore {
    fn insert(&self, row: &Row) -> Result<(), Error> {
        self.attempt(row, &serde_json::to_string(&row.detail)?)
    }
    fn insert_text(&self, row: &Row, detail: &str) -> Result<(), Error> {
        self.attempt(row, detail)
    }
    fn ping(&self) -> Result<(), Error> { Err(Error::Unsupported("ping")) }
    fn query(&self, _: &Filter) -> Result<Vec<Row>, Error> { Err(Error::Unsupported("query")) }
    fn count(&self, _: &Filter) -> Result<u64, Error> { Err(Error::Unsupported("count")) }
    fn list_unshipped(&self, _: u32) -> Result<Vec<Row>, Error> { Err(Error::Unsupported("list_unshipped")) }
    fn mark_shipped(&self, _: &[String]) -> Result<(), Error> { Err(Error::Unsupported("mark_shipped")) }
    fn purge(&self, _: &str, _: bool) -> Result<u64, Error> { Err(Error::Unsupported("purge")) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { Err(Error::Unsupported("max_monotonic_seq")) }
}

/// A core store shared with the handle it was opened from.
struct CoreStore(Arc<dyn Store>);

impl Store for CoreStore {
    fn insert(&self, row: &Row) -> Result<(), Error> { self.0.insert(row) }
    fn insert_text(&self, row: &Row, detail: &str) -> Result<(), Error> { self.0.insert_text(row, detail) }
    fn insert_stored(&self, row: &Row) -> Result<Row, Error> { self.0.insert_stored(row) }
    fn insert_stored_text(&self, row: &Row, detail: &str) -> Result<(Row, String), Error> {
        self.0.insert_stored_text(row, detail)
    }
    fn ping(&self) -> Result<(), Error> { self.0.ping() }
    fn query(&self, f: &Filter) -> Result<Vec<Row>, Error> { self.0.query(f) }
    fn count(&self, f: &Filter) -> Result<u64, Error> { self.0.count(f) }
    fn list_unshipped(&self, limit: u32) -> Result<Vec<Row>, Error> { self.0.list_unshipped(limit) }
    fn mark_shipped(&self, ids: &[String]) -> Result<(), Error> { self.0.mark_shipped(ids) }
    fn purge(&self, before: &str, respect: bool) -> Result<u64, Error> { self.0.purge(before, respect) }
    fn max_monotonic_seq(&self) -> Result<u64, Error> { self.0.max_monotonic_seq() }
}

enum CloseState {
    Open,
    Closing,
    Closed(StopReport),
}

pub struct Queue {
    id: u64,
    drainer: Arc<Drainer>,
    shared: Arc<Shared>,
    /// The core store for inline writes; `None` in pull mode.
    core: Option<(Arc<dyn Store>, bool)>,
    block: bool,
    state: Mutex<CloseState>,
    state_cv: Condvar,
    /// Queues this one replaced that are still being retired.
    retiring: Mutex<Vec<Arc<Queue>>>,
    retiring_cv: Condvar,
}

impl Drop for Queue {
    fn drop(&mut self) {
        // The drainer's own drop joins its thread, which in pull mode may
        // wait on a pump that is gone.
        self.shared.abandon();
    }
}

fn table() -> &'static Mutex<HashMap<u64, Arc<Queue>>> {
    static TABLE: OnceLock<Mutex<HashMap<u64, Arc<Queue>>>> = OnceLock::new();
    TABLE.get_or_init(|| Mutex::new(HashMap::new()))
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The queue with this id, until its pump has been handed `Closed`.
pub fn lookup(id: u64) -> Result<Arc<Queue>, Error> {
    lock(table()).get(&id).cloned().ok_or(Error::DrainerStopped)
}

impl Queue {
    /// Open a queue and enter it in the table. A `replaces` queue still
    /// open is retired on a thread of its own: flushed for up to 5 s, then
    /// closed within 2 s, with `audit_drain_install_incomplete` from the
    /// new queue when it could not finish.
    ///
    /// # Panics
    ///
    /// Panics if the OS cannot spawn the drain thread.
    pub fn open(backing: Backing, cfg: QueueConfig, replaces: Option<Arc<Queue>>) -> Result<Arc<Queue>, Error> {
        let shared = Arc::new(Shared::default());
        let sink = Arc::clone(&shared);
        let sys_log: SysLog = Arc::new(move |line: &str| sink.push(Item::Sys(line.to_owned())));
        let sink = Arc::clone(&shared);
        let on_late_stored: LateStored = Arc::new(move |id: &str| sink.recovered(id));
        let (store, core, on_stored): (Box<dyn Store>, _, Option<StoredRow>) = match backing {
            Backing::Core { store, returns_rows } => {
                if cfg.notify_stored && !returns_rows {
                    return Err(Error::Unsupported("notify_stored on a callback store"));
                }
                let on_stored = cfg.notify_stored.then(|| {
                    let sink = Arc::clone(&shared);
                    Arc::new(move |row: &Row, detail: &str| {
                        if let Ok(json) = crate::ffi::row_with_detail(row, detail) {
                            sink.push(Item::Stored(json));
                        }
                    }) as StoredRow
                });
                (Box::new(CoreStore(Arc::clone(&store))), Some((store, returns_rows)), on_stored)
            }
            Backing::Pull => {
                if cfg.notify_stored {
                    return Err(Error::BadRow("queue config: notify_stored is for a core store".into()));
                }
                (Box::new(PullStore(Arc::clone(&shared))), None, None)
            }
        };
        let block = cfg.drainer.on_full == OnFull::Block;
        let drainer = Drainer::with_hooks(store, cfg.drainer, DrainerHooks {
            sys_log: Some(sys_log),
            on_stored,
            on_late_stored: Some(on_late_stored),
        });
        let q = Arc::new(Queue {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            drainer,
            shared,
            core,
            block,
            state: Mutex::new(CloseState::Open),
            state_cv: Condvar::new(),
            retiring: Mutex::new(Vec::new()),
            retiring_cv: Condvar::new(),
        });
        lock(table()).insert(q.id, Arc::clone(&q));
        if let Some(old) = replaces.filter(|o| matches!(*lock(&o.state), CloseState::Open) && o.id != q.id) {
            lock(&q.retiring).push(Arc::clone(&old));
            let (new, old2) = (Arc::clone(&q), Arc::clone(&old));
            let spawned = thread::Builder::new()
                .name("fasten-queue-retire".into())
                .spawn(move || new.retire(&old2));
            if spawned.is_err() {
                q.retire(&old);
            }
        }
        Ok(q)
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    fn retire(&self, old: &Arc<Queue>) {
        let before = old.drainer.unstored_total();
        let flushed = old.drainer.flush(RETIRE_FLUSH);
        old.close(RETIRE_CLOSE);
        let unstored = old.drainer.unstored_total().saturating_sub(before);
        if !flushed || unstored > 0 {
            self.shared.sys("warn", "audit_drain_install_incomplete", &serde_json::json!({
                "flushed": flushed, "unstored": unstored,
            }));
        }
        lock(&self.retiring).retain(|o| !Arc::ptr_eq(o, old));
        self.retiring_cv.notify_all();
    }

    fn on_pump_thread(&self) -> bool {
        lock(&self.shared.m).pump == Some(thread::current().id())
    }

    /// Queue `row_json`. A queue that is closing, or full in `block` mode
    /// when called on the pump thread (which the drainer is waiting on),
    /// refuses it: `audit_drain_abandoned`, then the row is stored inline
    /// (`audit_drain_stored_inline` or `audit_sync_fallback_failed`), or in
    /// pull mode handed back for the caller to store and settle. A closed
    /// queue is `DrainerStopped`, with nothing emitted.
    pub fn submit(&self, row_json: &str) -> Result<Submitted, Error> {
        let (row, detail) = crate::ffi::row_and_detail(row_json)?;
        let closing = match &*lock(&self.state) {
            CloseState::Closed(_) => return Err(Error::DrainerStopped),
            CloseState::Closing => true,
            CloseState::Open => false,
        };
        let (reason, row, detail) = if closing {
            ("drainer_stopped", row, detail.to_owned())
        } else {
            let wait = !(self.core.is_none() && self.block && self.on_pump_thread());
            match self.drainer.offer_text(row, detail.to_owned(), wait) {
                Ok(()) => return Ok(Submitted::Queued),
                Err(refused) => match *refused {
                    (Offer::Full, row, detail) => ("queue_full_on_pump_thread", row, detail),
                    (Offer::Stopped, row, detail) => ("drainer_stopped", row, detail),
                },
            }
        };
        let abandoned = serde_json::json!({ "reason": reason, "row_id": row.id });
        let Some((store, returns_rows)) = &self.core else {
            let token = {
                let mut g = lock(&self.shared.m);
                if g.done {
                    return Err(Error::DrainerStopped);
                }
                let token = g.issue();
                g.inline.insert(token, row.id.clone());
                g.push(Item::Sys(sys_line("error", "audit_drain_abandoned", &abandoned)));
                token
            };
            self.shared.cv.notify_all();
            return Ok(Submitted::Insert { token });
        };
        self.shared.sys("error", "audit_drain_abandoned", &abandoned);
        let stored = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            if *returns_rows {
                let (stored, text) = store.insert_stored_text(&row, &detail)?;
                crate::ffi::row_with_detail(&stored, &text)
            } else {
                store.insert_text(&row, &detail)?;
                crate::ffi::row_with_detail(&row, &detail)
            }
        }));
        match stored {
            Ok(Ok(json)) => {
                self.shared.sys("info", "audit_drain_stored_inline", &serde_json::json!({ "row_id": row.id }));
                Ok(Submitted::Stored(json))
            }
            Ok(Err(e)) => Ok(self.fallback_failed(&row.id, error_type(&e))),
            Err(_) => Ok(self.fallback_failed(&row.id, "panic".to_owned())),
        }
    }

    fn fallback_failed(&self, row_id: &str, error_type: String) -> Submitted {
        self.shared.sys("error", "audit_sync_fallback_failed", &serde_json::json!({
            "error_type": error_type, "row_id": row_id,
        }));
        Submitted::Failed { error_type }
    }

    /// The next item for the pump, waiting up to `timeout`. One pump at a
    /// time: a call while another is waiting is refused. `Closed` comes once
    /// the close has finished, every item is taken, every token is settled
    /// and the drain thread has exited; the id is gone from then on.
    pub fn next(&self, timeout: Duration) -> Result<Item, Error> {
        struct Pumping<'a>(&'a AtomicBool);
        impl Drop for Pumping<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let shared = &self.shared;
        if shared.pumping.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
            return Err(Error::QueueMisuse("another thread is in fasten_queue_next on this queue"));
        }
        let _pumping = Pumping(&shared.pumping);
        let mut g = lock(&shared.m);
        if g.done {
            return Err(Error::DrainerStopped);
        }
        g.pump = Some(thread::current().id());
        let deadline = Instant::now() + timeout.min(MAX_WAIT);
        let item = loop {
            if g.dropped > 0 {
                let n = std::mem::take(&mut g.dropped);
                break Item::Sys(sys_line("warn", "audit_queue_events_dropped", &serde_json::json!({ "dropped": n })));
            }
            if let Some((token, row)) = g.insert.take() {
                if let Some(a) = g.attempt.as_mut().filter(|a| a.token == token) {
                    a.delivered = true;
                }
                break Item::Insert { token, row };
            }
            if let Some(item) = g.items.pop_front() {
                break item;
            }
            // A store call a bounded close left behind may still report
            // its row recovered; the drainer signals no exit, so poll.
            let drained = g.drained();
            if drained && self.drainer.finished() {
                g.done = true;
                break Item::Closed;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break Item::Timeout;
            }
            let wait = if drained { rem.min(EXIT_POLL) } else { rem };
            g = shared.cv.wait_timeout(g, wait).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        };
        drop(g);
        if item == Item::Closed {
            lock(table()).remove(&self.id);
        }
        Ok(item)
    }

    /// Report the outcome of the insert or inline insert handed out as
    /// `token`. A token settled already, or never handed out, is refused.
    pub fn settle(&self, token: u64, outcome: Settle) -> Result<(), Error> {
        let shared = &self.shared;
        let mut g = lock(&shared.m);
        if let Some(a) = g.attempt.as_mut().filter(|a| a.token == token && a.delivered && a.result.is_none()) {
            a.result = Some(outcome.into_result());
            drop(g);
            shared.cv.notify_all();
            return Ok(());
        }
        if let Some(row_id) = g.late.remove(&token) {
            if outcome.ok {
                g.push(Item::Sys(sys_line("info", "audit_drain_recovered_at_stop",
                                          &serde_json::json!({ "row_ids": [row_id] }))));
            }
            drop(g);
            shared.cv.notify_all();
            return Ok(());
        }
        if let Some(row_id) = g.inline.remove(&token) {
            let line = if outcome.ok {
                sys_line("info", "audit_drain_stored_inline", &serde_json::json!({ "row_id": row_id }))
            } else {
                sys_line("error", "audit_sync_fallback_failed", &serde_json::json!({
                    "error_type": outcome.type_name(), "row_id": row_id,
                }))
            };
            g.push(Item::Sys(line));
            drop(g);
            shared.cv.notify_all();
            return Ok(());
        }
        Err(Error::QueueMisuse(if token == 0 || token > g.next_token {
            "unknown token"
        } else {
            "token is not outstanding: settled already, or never handed to the pump"
        }))
    }

    /// Wait until the rows queued now, and those of a queue this one is
    /// retiring, are handled.
    pub fn flush(&self, timeout: Duration) -> bool {
        let timeout = timeout.min(MAX_WAIT);
        let deadline = Instant::now() + timeout;
        let retiring = lock(&self.retiring).clone();
        let mut drained = self.drainer.flush(timeout);
        for old in retiring {
            drained &= old.flush(deadline.saturating_duration_since(Instant::now()));
        }
        drained
    }

    /// Stats as [`Drainer::stats`] gives them.
    pub fn stats(&self) -> QueueStats {
        self.drainer.stats()
    }

    /// [`Queue::stats`] as JSON, with `events_dropped`.
    pub fn stats_json(&self) -> Result<String, Error> {
        let mut v = serde_json::to_value(self.stats())?;
        if let Some(o) = v.as_object_mut() {
            o.insert("events_dropped".into(), lock(&self.shared.m).dropped_total.into());
        }
        Ok(v.to_string())
    }

    /// Close within `timeout`: each queued row gets one more attempt, then
    /// rows not stored by the deadline are reported lost. A pull-mode
    /// insert the pump still holds is settled late; a success is reported
    /// with `audit_drain_recovered_at_stop`. Queues this one is retiring
    /// are closed within the same deadline, and the rows they lose are in
    /// the report. A second close waits for the first, up to its own
    /// deadline, and returns its report.
    pub fn close(&self, timeout: Duration) -> StopReport {
        let timeout = timeout.min(MAX_WAIT);
        let deadline = Instant::now() + timeout;
        {
            let mut st = lock(&self.state);
            loop {
                match &*st {
                    CloseState::Open => break,
                    CloseState::Closed(r) => return r.clone(),
                    CloseState::Closing => {}
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    return StopReport { stopped: false, lost_row_ids: Vec::new() };
                }
                st = self.state_cv.wait_timeout(st, rem).unwrap_or_else(std::sync::PoisonError::into_inner).0;
            }
            *st = CloseState::Closing;
        }
        let mut report = self.drainer.stop_within(timeout);
        if self.core.is_none() {
            self.shared.abandon();
        }
        let retiring = lock(&self.retiring).clone();
        for old in retiring {
            for id in old.close(deadline.saturating_duration_since(Instant::now())).lost_row_ids {
                if !report.lost_row_ids.contains(&id) {
                    report.lost_row_ids.push(id);
                }
            }
        }
        {
            let mut r = lock(&self.retiring);
            while !r.is_empty() {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    report.stopped = false;
                    break;
                }
                r = self.retiring_cv.wait_timeout(r, rem).unwrap_or_else(std::sync::PoisonError::into_inner).0;
            }
        }
        lock(&self.shared.m).closed = true;
        self.shared.cv.notify_all();
        *lock(&self.state) = CloseState::Closed(report.clone());
        self.state_cv.notify_all();
        report
    }
}
