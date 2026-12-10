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
    QueueStats, RowFinished, StopReport, StoredRow, SysLog,
};
use crate::error::Error;
use crate::row::Row;
use crate::store::{Filter, Store};

/// Sys events and stored-row notices an outbox holds before it drops one,
/// so a pump that stops pulling costs bounded memory.
const OUTBOX_LIMIT: usize = 10_000;

/// Row ids of each kind one `audit_queue_events_dropped` carries; past it
/// they are counted, so a pump that stops pulling costs bounded memory.
const DROPPED_IDS_LIMIT: usize = 100;

/// How often a retirement's flush checks whether the new queue is closing.
const RETIRE_STEP: Duration = Duration::from_millis(50);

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
    /// error, so the drainer retries the row instead of waiting forever,
    /// or a rejection when `json` is an object that still says
    /// `"rejected": true`, as the host meant.
    pub fn unreadable(json: Option<&str>) -> Settle {
        let rejected = json
            .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
            .is_some_and(|v| v.get("rejected") == Some(&serde_json::Value::Bool(true)));
        Settle { ok: false, error_type: Some("SettleUnreadable".into()), rejected, ..Settle::default() }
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

/// An outbox item, and whether it is kept when the outbox is full.
struct Entry {
    item: Item,
    keep: bool,
}

/// A stored row, or a sys line that names rows or is an error, is kept
/// over other lines when the outbox is full: it is what a loss is told by.
fn keeps(item: &Item) -> bool {
    match item {
        Item::Sys(line) => serde_json::from_str::<serde_json::Value>(line).is_ok_and(|v| {
            v.get("level").and_then(|l| l.as_str()) == Some("error")
                || v.get("row_id").is_some()
                || v.get("row_ids").is_some()
                || v.get("event").and_then(|e| e.as_str()) == Some("audit_drain_install_incomplete")
        }),
        _ => true,
    }
}

/// The row ids an item names, and whether it says they are stored: a
/// stored row, `audit_drain_stored_inline` or `audit_drain_recovered_at_stop`.
fn row_ids(item: &Item) -> (Vec<String>, bool) {
    let (Item::Sys(json) | Item::Stored(json)) = item else { return (Vec::new(), false) };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(json) else { return (Vec::new(), false) };
    let one = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_owned);
    if let Item::Stored(_) = item {
        return (one("id").into_iter().collect(), true);
    }
    let mut ids: Vec<String> = one("row_id").into_iter().collect();
    if let Some(many) = v.get("row_ids").and_then(|x| x.as_array()) {
        ids.extend(many.iter().filter_map(|x| x.as_str().map(str::to_owned)));
    }
    let stored = matches!(one("event").as_deref(), Some("audit_drain_stored_inline" | "audit_drain_recovered_at_stop"));
    (ids, stored)
}

/// Row ids named by dropped items, up to [`DROPPED_IDS_LIMIT`], and how
/// many more there were.
#[derive(Default)]
struct DroppedIds {
    ids: Vec<String>,
    omitted: u64,
}

impl DroppedIds {
    fn add(&mut self, ids: Vec<String>) {
        for id in ids {
            if self.ids.len() < DROPPED_IDS_LIMIT {
                self.ids.push(id);
            } else {
                self.omitted += 1;
            }
        }
    }

    /// Put the ids in `fields` as `key`, with `key_omitted` when any were
    /// left out, and start again.
    fn take_into(&mut self, fields: &mut serde_json::Value, key: &str) {
        let DroppedIds { ids, omitted } = std::mem::take(self);
        if !ids.is_empty() {
            fields[key] = ids.into();
        }
        if omitted > 0 {
            fields[format!("{key}_omitted")] = omitted.into();
        }
    }
}

#[derive(Default)]
struct Inner {
    /// Sys and stored items, oldest first.
    items: VecDeque<Entry>,
    /// Items in `items` not kept over others.
    droppable: usize,
    /// The insert waiting for the pump, as (token, row); the drainer has
    /// at most one, and it goes out ahead of `items`.
    insert: Option<(u64, String)>,
    dropped: u64,
    /// Rows named by kept items dropped since the pump last heard: those
    /// the items say are stored, and the others.
    dropped_stored_ids: DroppedIds,
    dropped_row_ids: DroppedIds,
    dropped_total: u64,
    next_token: u64,
    attempt: Option<Attempt>,
    /// Delivered inserts a bounded close gave up on, by token: the row id.
    late: HashMap<u64, String>,
    /// Inline inserts a refused submit handed back, by token: the row id.
    inline: HashMap<u64, String>,
    /// Refused submits storing their row inline in a core store now.
    inline_busy: usize,
    /// A bounded close gave up: inserts fail without reaching the pump.
    abandoned: bool,
    /// The queue's close has finished.
    closed: bool,
    /// The pump has been handed `Closed`.
    done: bool,
    pump: Option<ThreadId>,
}

impl Inner {
    /// Add an item. When full, the oldest item not kept goes, else the new
    /// one if it is not kept, else the oldest, whose row ids the pump's
    /// `audit_queue_events_dropped` then names.
    fn push(&mut self, item: Item) {
        let keep = keeps(&item);
        if self.items.len() >= OUTBOX_LIMIT {
            self.dropped += 1;
            self.dropped_total += 1;
            if self.droppable > 0 {
                if let Some(i) = self.items.iter().position(|e| !e.keep) {
                    self.items.remove(i);
                    self.droppable -= 1;
                }
            } else if !keep {
                return;
            } else if let Some(e) = self.items.pop_front() {
                match row_ids(&e.item) {
                    (ids, true) => self.dropped_stored_ids.add(ids),
                    (ids, false) => self.dropped_row_ids.add(ids),
                }
            }
        }
        if !keep {
            self.droppable += 1;
        }
        self.items.push_back(Entry { item, keep });
    }

    fn pop(&mut self) -> Option<Item> {
        let e = self.items.pop_front()?;
        if !e.keep {
            self.droppable -= 1;
        }
        Some(e.item)
    }

    fn issue(&mut self) -> u64 {
        self.next_token += 1;
        self.next_token
    }

    fn drained(&self) -> bool {
        self.closed && self.items.is_empty() && self.insert.is_none() && self.dropped == 0 && self.attempt.is_none()
            && self.late.is_empty() && self.inline.is_empty() && self.inline_busy == 0
    }
}

/// A queue's outbox and pull-mode state, behind one lock. Never held while
/// calling into the drainer.
#[derive(Default)]
struct Shared {
    m: Mutex<Inner>,
    cv: Condvar,
    pumping: AtomicBool,
    /// A wake the pump has not had: the call waiting, or the next one,
    /// returns `Timeout` once it has no item to hand out. Read under `m`.
    woken: AtomicBool,
}

impl Shared {
    fn sys(&self, level: &str, event: &str, fields: &serde_json::Value) {
        self.push(Item::Sys(sys_line(level, event, fields)));
    }

    fn push(&self, item: Item) {
        lock(&self.m).push(item);
        self.cv.notify_all();
    }

    /// Get the pump out of [`Queue::next`]: something it waits on changed
    /// without an item to hand it.
    fn wake(&self) {
        self.woken.store(true, Ordering::SeqCst);
        // Taken so a pump between reading the flag and waiting gets the
        // notify.
        drop(lock(&self.m));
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
    /// The process that opened the queue. A forked child inherits the
    /// queue without its drain thread, and with its locks in whatever state
    /// other threads held them, so the queue refuses every call there.
    pid: u32,
    drainer: Arc<Drainer>,
    shared: Arc<Shared>,
    /// The core store for inline writes; `None` in pull mode.
    core: Option<(Arc<dyn Store>, bool)>,
    block: bool,
    state: Mutex<CloseState>,
    state_cv: Condvar,
    /// When the close under way must finish; a later close with an
    /// earlier deadline brings it forward.
    close_by: Mutex<Option<Instant>>,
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

type Table = HashMap<u64, Arc<Queue>>;

fn table() -> &'static Mutex<Table> {
    static TABLE: OnceLock<Mutex<Table>> = OnceLock::new();
    let mut fresh = false;
    let table = TABLE.get_or_init(|| {
        fresh = true;
        Mutex::new(HashMap::new())
    });
    #[cfg(unix)]
    if fresh {
        fork::hold_table_across_fork();
    }
    table
}

/// A child forked while another thread held the table lock would inherit
/// it locked, and its first queue call would wait forever. The forking
/// thread holds the lock across `fork()` and lets go on both sides.
#[cfg(unix)]
mod fork {
    use std::cell::RefCell;
    use std::os::raw::c_int;
    use std::sync::MutexGuard;

    type Hook = Option<unsafe extern "C" fn()>;

    extern "C" {
        fn pthread_atfork(prepare: Hook, parent: Hook, child: Hook) -> c_int;
    }

    thread_local! {
        static HELD: RefCell<Option<MutexGuard<'static, super::Table>>> = const { RefCell::new(None) };
    }

    unsafe extern "C" fn prepare() {
        let guard = super::lock(super::table());
        HELD.with(|h| *h.borrow_mut() = Some(guard));
    }

    unsafe extern "C" fn release() {
        HELD.with(|h| drop(h.borrow_mut().take()));
    }

    pub(super) fn hold_table_across_fork() {
        // SAFETY: the hooks are plain functions that live for the process.
        unsafe {
            pthread_atfork(Some(prepare), Some(release), Some(release));
        }
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The queue with this id, until its pump has been handed `Closed`. A
/// queue opened by another process (this one's parent) is `DrainerStopped`.
pub fn lookup(id: u64) -> Result<Arc<Queue>, Error> {
    lock(table()).get(&id).filter(|q| q.owned()).cloned().ok_or(Error::DrainerStopped)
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
        let sink = Arc::clone(&shared);
        let on_finished: RowFinished = Arc::new(move || sink.wake());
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
            on_finished: Some(on_finished),
        });
        let q = Arc::new(Queue {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            pid: std::process::id(),
            drainer,
            shared,
            core,
            block,
            state: Mutex::new(CloseState::Open),
            state_cv: Condvar::new(),
            close_by: Mutex::new(None),
            retiring: Mutex::new(Vec::new()),
            retiring_cv: Condvar::new(),
        });
        lock(table()).insert(q.id, Arc::clone(&q));
        if let Some(old) = replaces.filter(|o| o.owned() && matches!(*lock(&o.state), CloseState::Open) && o.id != q.id) {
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

    /// Whether this process opened the queue. Checked before any of the
    /// queue's own locks are taken.
    fn owned(&self) -> bool {
        self.pid == std::process::id()
    }

    fn retire(&self, old: &Arc<Queue>) {
        let before = old.drainer.unstored_total();
        // In steps, so a close of this queue, which closes `old` itself,
        // does not wait out the whole flush.
        let until = Instant::now() + RETIRE_FLUSH;
        let flushed = loop {
            let rem = until.saturating_duration_since(Instant::now());
            if old.drainer.flush(rem.min(RETIRE_STEP)) {
                break true;
            }
            if rem <= RETIRE_STEP || !matches!(*lock(&self.state), CloseState::Open) {
                break false;
            }
        };
        old.close(RETIRE_CLOSE);
        let unstored = old.drainer.unstored_total().saturating_sub(before);
        if !flushed || unstored > 0 {
            self.shared.sys("warn", "audit_drain_install_incomplete", &serde_json::json!({
                "flushed": flushed, "unstored": unstored,
            }));
        }
        lock(&self.retiring).retain(|o| !Arc::ptr_eq(o, old));
        self.retiring_cv.notify_all();
        self.shared.wake();
    }

    /// Whether the calling thread may be the one the drainer waits on: the
    /// pump thread, or any thread before one has called `next`, as the
    /// caller may be the pump still to make its first call.
    fn on_pump_thread(&self) -> bool {
        lock(&self.shared.m).pump.is_none_or(|p| p == thread::current().id())
    }

    /// Queue `row_json`. A queue that is closing, or full in `block` mode
    /// when called on the pump thread (which the drainer is waiting on) or
    /// before any thread has called `next`, refuses it: `audit_drain_abandoned`, then the row is stored inline
    /// (`audit_drain_stored_inline` or `audit_sync_fallback_failed`), or in
    /// pull mode handed back for the caller to store and settle. A closed
    /// queue, or one another process opened, is `DrainerStopped`, with
    /// nothing emitted.
    pub fn submit(&self, row_json: &str) -> Result<Submitted, Error> {
        if !self.owned() {
            return Err(Error::DrainerStopped);
        }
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
        {
            // Counted, so the pump is not handed `Closed`, and the host does
            // not free the store, while this call is still using it.
            let mut g = lock(&self.shared.m);
            if g.done {
                return Err(Error::DrainerStopped);
            }
            g.inline_busy += 1;
            g.push(Item::Sys(sys_line("error", "audit_drain_abandoned", &abandoned)));
        }
        self.shared.cv.notify_all();
        let stored = panic::catch_unwind(panic::AssertUnwindSafe(|| {
            if *returns_rows {
                let (stored, text) = store.insert_stored_text(&row, &detail)?;
                crate::ffi::row_with_detail(&stored, &text)
            } else {
                store.insert_text(&row, &detail)?;
                crate::ffi::row_with_detail(&row, &detail)
            }
        }));
        let failed = |error_type: String| {
            let line = sys_line("error", "audit_sync_fallback_failed", &serde_json::json!({
                "error_type": error_type, "row_id": row.id,
            }));
            (Submitted::Failed { error_type }, line)
        };
        let (submitted, line) = match stored {
            Ok(Ok(json)) => (
                Submitted::Stored(json),
                sys_line("info", "audit_drain_stored_inline", &serde_json::json!({ "row_id": row.id })),
            ),
            Ok(Err(e)) => failed(error_type(&e)),
            Err(_) => failed("panic".to_owned()),
        };
        {
            let mut g = lock(&self.shared.m);
            g.push(Item::Sys(line));
            g.inline_busy -= 1;
        }
        self.shared.cv.notify_all();
        Ok(submitted)
    }

    /// The next item for the pump, waiting up to `timeout`. One pump at a
    /// time: a call while another is waiting is refused. `Closed` comes once
    /// the close has finished, every item is taken, every token is settled
    /// and the drain thread has exited; the id is gone from then on.
    ///
    /// `Timeout` comes early on a wake: a row finished, a flush returned
    /// drained, a close finished, a replaced queue finished retiring, or
    /// [`Queue::wake`]. A wake while no call waits ends the next call that
    /// finds no item at once, so a pump that checks its own state before
    /// each call can wait long.
    pub fn next(&self, timeout: Duration) -> Result<Item, Error> {
        struct Pumping<'a>(&'a AtomicBool);
        impl Drop for Pumping<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        if !self.owned() {
            return Err(Error::DrainerStopped);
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
                let mut fields = serde_json::json!({ "dropped": n });
                g.dropped_row_ids.take_into(&mut fields, "row_ids");
                g.dropped_stored_ids.take_into(&mut fields, "stored_row_ids");
                break Item::Sys(sys_line("warn", "audit_queue_events_dropped", &fields));
            }
            if let Some((token, row)) = g.insert.take() {
                if let Some(a) = g.attempt.as_mut().filter(|a| a.token == token) {
                    a.delivered = true;
                }
                break Item::Insert { token, row };
            }
            if let Some(item) = g.pop() {
                break item;
            }
            // A store call a bounded close left behind may still report
            // its row recovered; the drainer signals no exit, so poll. A
            // queue being retired may still report it could not finish.
            let drained = g.drained() && lock(&self.retiring).is_empty();
            if drained && self.drainer.finished() {
                g.done = true;
                break Item::Closed;
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() || shared.woken.swap(false, Ordering::SeqCst) {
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
        if !self.owned() {
            return Err(Error::DrainerStopped);
        }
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
    /// retiring, are handled, and wake the pump if they are. False at once
    /// in a process that did not open the queue.
    pub fn flush(&self, timeout: Duration) -> bool {
        if !self.owned() {
            return false;
        }
        let timeout = timeout.min(MAX_WAIT);
        let deadline = Instant::now() + timeout;
        let retiring = lock(&self.retiring).clone();
        let mut drained = self.drainer.flush(timeout);
        for old in retiring {
            drained &= old.flush(deadline.saturating_duration_since(Instant::now()));
        }
        if drained {
            self.shared.wake();
        }
        drained
    }

    /// Wake the pump (see [`Queue::next`]). Does nothing in a process that
    /// did not open the queue.
    pub fn wake(&self) {
        if self.owned() {
            self.shared.wake();
        }
    }

    /// All zero in a process that did not open the queue.
    pub fn stats(&self) -> QueueStats {
        if !self.owned() {
            return QueueStats::default();
        }
        self.drainer.stats()
    }

    /// Sys and stored items the outbox has dropped since the queue opened;
    /// zero in a process that did not open the queue.
    pub fn events_dropped(&self) -> u64 {
        if !self.owned() {
            return 0;
        }
        lock(&self.shared.m).dropped_total
    }

    /// [`Queue::stats`] and [`Queue::events_dropped`] as one JSON object.
    pub fn stats_json(&self) -> Result<String, Error> {
        #[derive(serde::Serialize)]
        struct Stats {
            #[serde(flatten)]
            drainer: QueueStats,
            events_dropped: u64,
        }
        if !self.owned() {
            return Err(Error::DrainerStopped);
        }
        Ok(serde_json::to_string(&Stats { drainer: self.stats(), events_dropped: self.events_dropped() })?)
    }

    /// Close within `timeout`: each queued row gets one more attempt, then
    /// rows not stored by the deadline are reported lost. A pull-mode
    /// insert the pump still holds is settled late; a success is reported
    /// with `audit_drain_recovered_at_stop`. Queues this one is retiring
    /// are closed within the same deadline, and the rows they lose are in
    /// the report. A second close brings the first's deadline forward to
    /// its own if that is earlier, and returns the first's report. In a
    /// process that did not open the queue it does nothing and reports
    /// `stopped: false` with no rows.
    pub fn close(&self, timeout: Duration) -> StopReport {
        if !self.owned() {
            return StopReport { stopped: false, lost_row_ids: Vec::new() };
        }
        let timeout = timeout.min(MAX_WAIT);
        let deadline = Instant::now() + timeout;
        // Taken as the state goes to Closing: a retirement that finishes
        // meanwhile leaves `retiring`, and a second close of its queue
        // returns the report with the rows it lost.
        let retiring = {
            let mut st = lock(&self.state);
            match &*st {
                CloseState::Open => {
                    *st = CloseState::Closing;
                    let mut by = lock(&self.close_by);
                    *by = Some(by.map_or(deadline, |b| b.min(deadline)));
                    lock(&self.retiring).clone()
                }
                CloseState::Closed(r) => return r.clone(),
                CloseState::Closing => {
                    drop(st);
                    self.hasten(deadline);
                    // Not bounded by `deadline` itself: the first close now
                    // finishes by it, apart from handing over what it holds,
                    // and its report is the only one with every lost row.
                    let mut st = lock(&self.state);
                    loop {
                        if let CloseState::Closed(r) = &*st {
                            return r.clone();
                        }
                        st = self.state_cv.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
                    }
                }
            }
        };
        let mut report = self.drainer.stop_within(timeout);
        if self.core.is_none() {
            self.shared.abandon();
        }
        for old in retiring {
            for id in old.close(self.remaining()).lost_row_ids {
                if !report.lost_row_ids.contains(&id) {
                    report.lost_row_ids.push(id);
                }
            }
        }
        {
            let mut r = lock(&self.retiring);
            while !r.is_empty() {
                let rem = self.remaining();
                if rem.is_zero() {
                    report.stopped = false;
                    break;
                }
                r = self.retiring_cv.wait_timeout(r, rem).unwrap_or_else(std::sync::PoisonError::into_inner).0;
            }
        }
        lock(&self.shared.m).closed = true;
        self.shared.wake();
        *lock(&self.state) = CloseState::Closed(report.clone());
        self.state_cv.notify_all();
        report
    }

    fn remaining(&self) -> Duration {
        lock(&self.close_by).map_or(Duration::ZERO, |by| by.saturating_duration_since(Instant::now()))
    }

    /// Bring the close under way, and those of the queues this one is
    /// retiring, forward to `deadline`.
    fn hasten(&self, deadline: Instant) {
        {
            let mut by = lock(&self.close_by);
            *by = Some(by.map_or(deadline, |b| b.min(deadline)));
        }
        self.drainer.hasten_stop(deadline);
        let retiring = lock(&self.retiring).clone();
        for old in retiring {
            old.hasten(deadline);
        }
        let _r = lock(&self.retiring);
        self.retiring_cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(level: &str, fields: &serde_json::Value) -> Item {
        Item::Sys(sys_line(level, "e", fields))
    }

    /// A full outbox drops a line that names no row before one that does,
    /// then the new line if it names none, then the oldest, by row id.
    #[test]
    fn full_outbox_drops_what_tells_no_loss_first() {
        let mut g = Inner::default();
        g.push(line("error", &serde_json::json!({ "row_id": "kept" })));
        for _ in 1..OUTBOX_LIMIT {
            g.push(line("info", &serde_json::json!({})));
        }
        g.push(Item::Stored(r#"{"id":"s"}"#.into()));
        assert_eq!((g.items.len(), g.dropped, g.droppable), (OUTBOX_LIMIT, 1, OUTBOX_LIMIT - 2));
        assert!(matches!(&g.items[0].item, Item::Sys(l) if l.contains("kept")));
        while g.droppable > 0 {
            g.push(line("warn", &serde_json::json!({ "row_ids": ["r"] })));
        }
        g.push(line("info", &serde_json::json!({})));
        assert!(g.items.iter().all(|e| e.keep));
        assert!(g.dropped_row_ids.ids.is_empty());
        g.push(line("warn", &serde_json::json!({ "row_ids": ["r2"] })));
        g.push(line("warn", &serde_json::json!({ "row_ids": ["r3"] })));
        assert_eq!(g.dropped_row_ids.ids, ["kept"]);
        assert_eq!(g.dropped_stored_ids.ids, ["s"]);
        assert_eq!(g.items.len(), OUTBOX_LIMIT);
    }

    /// Dropped items carry at most `DROPPED_IDS_LIMIT` row ids of each kind
    /// into the event and count the rest; ids of stored rows go apart.
    #[test]
    fn dropped_row_ids_are_bounded_and_kept_apart() {
        let mut g = Inner::default();
        let n = OUTBOX_LIMIT + 6 * DROPPED_IDS_LIMIT;
        for i in 0..n {
            let item = match i % 3 {
                0 => Item::Stored(format!(r#"{{"id":"s{i}"}}"#)),
                1 => Item::Sys(sys_line("info", "audit_drain_stored_inline", &serde_json::json!({ "row_id": format!("i{i}") }))),
                _ => Item::Sys(sys_line("error", "audit_drain_dead_letter", &serde_json::json!({ "row_id": format!("d{i}") }))),
            };
            g.push(item);
        }
        let dropped = n - OUTBOX_LIMIT;
        assert_eq!(g.dropped as usize, dropped);
        assert_eq!(g.dropped_row_ids.ids.len() + g.dropped_row_ids.omitted as usize, dropped / 3);
        assert_eq!(g.dropped_stored_ids.ids.len() + g.dropped_stored_ids.omitted as usize, 2 * dropped / 3);
        assert_eq!(g.dropped_row_ids.ids.len(), DROPPED_IDS_LIMIT);
        assert_eq!(g.dropped_stored_ids.ids.len(), DROPPED_IDS_LIMIT);
        assert!(g.dropped_row_ids.ids.iter().all(|id| id.starts_with('d')));
        assert!(g.dropped_stored_ids.ids.iter().all(|id| !id.starts_with('d')));
        let mut fields = serde_json::json!({});
        g.dropped_row_ids.take_into(&mut fields, "row_ids");
        g.dropped_stored_ids.take_into(&mut fields, "stored_row_ids");
        assert_eq!(fields["row_ids_omitted"], dropped / 3 - DROPPED_IDS_LIMIT);
        assert_eq!(fields["stored_row_ids_omitted"], 2 * dropped / 3 - DROPPED_IDS_LIMIT);
        assert!(g.dropped_row_ids.ids.is_empty() && g.dropped_stored_ids.omitted == 0);
    }
}
