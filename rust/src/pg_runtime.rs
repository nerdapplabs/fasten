//! Running the sync `postgres` client from async code. The client runs its
//! own runtime and panics on a thread that drives a tokio runtime ("Cannot
//! start a runtime from within a runtime"), on every call and when it is
//! dropped. Shared by the audit and stream stores.

/// True on a thread that drives a tokio runtime.
pub(crate) fn in_runtime() -> bool {
    tokio::runtime::Handle::try_current().is_ok()
}

/// Runs `f` here, or on a scoped thread when this thread drives a tokio
/// runtime, so a store opened or called from async code works.
pub(crate) fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    if !in_runtime() {
        return f();
    }
    std::thread::scope(|s| s.spawn(f).join().unwrap_or_else(|p| std::panic::resume_unwind(p)))
}

/// A value that runs a Postgres client's runtime when dropped: a client, or
/// a store holding one. On a runtime thread it is dropped on a thread of
/// its own instead.
pub(crate) struct DropOffRuntime<T: Send + 'static>(Option<T>);

impl<T: Send + 'static> DropOffRuntime<T> {
    pub(crate) fn new(value: T) -> Self {
        Self(Some(value))
    }
}

/// A store's connection.
pub(crate) type Conn = DropOffRuntime<pg::Client>;

/// Drops `value` on a new thread. If the OS refuses one, it is leaked
/// rather than dropped here: dropping it on the runtime thread panics, and
/// a panic in drop during unwinding aborts the process.
fn drop_off_runtime<T: Send + 'static>(value: T) {
    let value = std::mem::ManuallyDrop::new(value);
    let spawned = std::thread::Builder::new()
        .name("fasten-pg-close".into())
        .spawn(move || drop(std::mem::ManuallyDrop::into_inner(value)));
    if spawned.is_err() {
        eprintln!("fasten: no thread to close a Postgres connection on; it was left open");
    }
}

impl<T: Send + 'static> std::ops::Deref for DropOffRuntime<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.0.as_ref().expect("the value is taken only on drop")
    }
}

impl<T: Send + 'static> std::ops::DerefMut for DropOffRuntime<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.as_mut().expect("the value is taken only on drop")
    }
}

impl<T: Send + 'static> Drop for DropOffRuntime<T> {
    fn drop(&mut self) {
        if let Some(value) = self.0.take().filter(|_| in_runtime()) {
            drop_off_runtime(value);
        }
    }
}
