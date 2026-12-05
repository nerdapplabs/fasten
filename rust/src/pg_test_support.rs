//! Postgres helpers for the tests: the test database, table names no other
//! test uses, and dropping them afterwards.

/// The DSN of the test database. Without one the Postgres tests return
/// early, unless FASTEN_REQUIRE_POSTGRES=1 says they must run.
pub(crate) fn dsn() -> Option<String> {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_DSN is not set"
    );
    dsn
}

pub(crate) fn client(dsn: &str) -> ::pg::Client {
    ::pg::Client::connect(dsn, ::pg::NoTls).expect("connect")
}

/// A table name no other test uses.
pub(crate) fn table(prefix: &str) -> String {
    format!("{prefix}_{}", &uuid::Uuid::new_v4().simple().to_string()[..10])
}

/// Drops its table when the test ends.
pub(crate) struct DropTable(pub(crate) String, pub(crate) String);

impl Drop for DropTable {
    fn drop(&mut self) {
        if let Ok(mut c) = ::pg::Client::connect(&self.0, ::pg::NoTls) {
            let _ = c.batch_execute(&format!("DROP TABLE IF EXISTS {}", self.1));
        }
    }
}

/// The detail column text of every row, by id.
pub(crate) fn raw_details(dsn: &str, table: &str) -> std::collections::HashMap<String, String> {
    client(dsn)
        .query(&format!("SELECT id, detail FROM {table}") as &str, &[])
        .unwrap()
        .iter()
        .map(|r| (r.get(0), r.get(1)))
        .collect()
}
