//! The SDK's stream stores over fasten-core's: the failure count the
//! writer keeps, and the SDK's error type. Postgres calls and the drop run
//! off a tokio runtime thread, where the sync client panics.

use std::sync::atomic::{AtomicU64, Ordering};

use chrono::{DateTime, Utc};
use fasten_core::store::stream::{StreamPayload, StreamStore as CoreStore};

use crate::streams::{StreamFilter, StreamRow};
use crate::Error;

/// Where a core store's calls run, and how it is dropped.
pub(crate) trait Runner {
    fn run<T: Send>(f: impl FnOnce() -> T + Send) -> T;
    fn dispose<S: Send + 'static>(store: S) {
        drop(store);
    }
}

/// On the calling thread.
#[cfg(feature = "store-sqlite")]
pub(crate) struct Here;

#[cfg(feature = "store-sqlite")]
impl Runner for Here {
    fn run<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        f()
    }
}

/// Off a tokio runtime thread.
#[cfg(feature = "store-postgres")]
pub(crate) struct OffTokio;

#[cfg(feature = "store-postgres")]
impl Runner for OffTokio {
    fn run<T: Send>(f: impl FnOnce() -> T + Send) -> T {
        crate::pg_runtime::off_runtime(f)
    }
    fn dispose<S: Send + 'static>(store: S) {
        drop(crate::pg_runtime::DropOffRuntime::new(store));
    }
}

pub(crate) struct CoreStream<S: CoreStore + 'static, R: Runner> {
    // `None` only once dropped.
    store: Option<S>,
    write_failures: AtomicU64,
    runner: std::marker::PhantomData<R>,
}

impl<S: CoreStore + 'static, R: Runner> Drop for CoreStream<S, R> {
    fn drop(&mut self) {
        if let Some(s) = self.store.take() {
            R::dispose(s);
        }
    }
}

fn err(e: fasten_core::Error) -> Error {
    Error::StreamStore(e.to_string())
}

impl<S: CoreStore + 'static, R: Runner> CoreStream<S, R> {
    pub(crate) fn new(store: S) -> Self {
        Self { store: Some(store), write_failures: AtomicU64::new(0), runner: std::marker::PhantomData }
    }

    fn call<T: Send>(&self, f: impl FnOnce(&S) -> Result<T, fasten_core::Error> + Send) -> Result<T, Error> {
        let store = self.store.as_ref().expect("the store is taken only on drop");
        R::run(|| f(store)).map_err(err)
    }

    pub(crate) fn write_failures(&self) -> u64 {
        self.write_failures.load(Ordering::Relaxed)
    }

    pub(crate) fn insert(&self, row: &StreamRow) -> Result<(), Error> {
        self.call(|s| s.insert(&StreamPayload::from_row(row.clone())))
    }

    pub(crate) fn query(&self, filter: &StreamFilter, limit: u32) -> Result<Vec<StreamRow>, Error> {
        self.call(|s| s.query(filter, limit))
    }

    pub(crate) fn count_matching(&self, filter: &StreamFilter) -> Result<u64, Error> {
        self.call(|s| s.count_matching(filter))
    }

    pub(crate) fn search(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<StreamRow>, Error> {
        self.call(|s| s.search(q, since, until, limit))
    }

    pub(crate) fn purge(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let cutoff = crate::canonical_ts(&before);
        self.call(|s| s.purge(&cutoff))
    }

    pub(crate) fn upgrade_tenant_column(&self) -> Result<fasten_core::store::stream::TenantUpgrade, Error> {
        self.call(CoreStore::upgrade_tenant_column)
    }

    pub(crate) fn note_write_failure(&self) {
        self.write_failures.fetch_add(1, Ordering::Relaxed);
    }
}

/// `StreamStore` for a public store holding a [`CoreStream`] as `inner`.
macro_rules! core_stream_store {
    ($t:ty) => {
        impl $t {
            /// Failed writes that were dropped.
            pub fn write_failures(&self) -> u64 {
                self.inner.write_failures()
            }

            /// Upgrade a table created before `tenant_id`: add the column
            /// if it lacks it, fill it from each row's payload in batches
            /// that each commit, until a pass fills nothing, then build its
            /// index (on PostgreSQL concurrently). Until it has run, rows
            /// stored before the column existed match no tenant scope.
            /// Upgrade every writer of the table first. It blocks until
            /// done; running it again, or alongside another upgrade, is
            /// safe. On PostgreSQL it needs SELECT and UPDATE on the table,
            /// and the table's owner when the column or index is missing.
            pub fn upgrade_tenant_column(&self) -> Result<$crate::TenantUpgrade, $crate::Error> {
                self.inner.upgrade_tenant_column()
            }
        }

        impl $crate::streams::StreamStore for $t {
            fn insert(&self, row: &$crate::streams::StreamRow) -> Result<(), $crate::Error> {
                self.inner.insert(row)
            }
            fn query(&self, filter: &$crate::streams::StreamFilter, limit: u32) -> Result<Vec<$crate::streams::StreamRow>, $crate::Error> {
                self.inner.query(filter, limit)
            }
            fn count_matching(&self, filter: &$crate::streams::StreamFilter) -> Result<u64, $crate::Error> {
                self.inner.count_matching(filter)
            }
            fn search(&self, q: &str, since: &str, until: Option<&str>, limit: u32) -> Result<Vec<$crate::streams::StreamRow>, $crate::Error> {
                self.inner.search(q, since, until, limit)
            }
            fn purge(&self, before: chrono::DateTime<chrono::Utc>) -> Result<u64, $crate::Error> {
                self.inner.purge(before)
            }
            fn note_write_failure(&self) {
                self.inner.note_write_failure();
            }
            fn degraded(&self) -> bool {
                self.inner.write_failures() > 0
            }
            fn counts_by_tenant(&self) -> bool {
                true
            }
        }
    };
}
pub(crate) use core_stream_store;
