//! A Postgres that accepts only TLS: `sslmode=require` connects over TLS
//! and a store works on it; a plaintext connection is refused with the
//! server's reason.
//!
//! Needs `FASTEN_TEST_POSTGRES_TLS_DSN`, a DSN with no `sslmode` for a server
//! set up by `tests/pg_tls_setup.sh`, and `SSL_CERT_FILE` naming the
//! `roots.pem` it writes. Without the DSN the tests return early, unless
//! `FASTEN_REQUIRE_POSTGRES=1`, which makes them fail.

#![cfg(feature = "postgres")]

use fasten_core::store::postgres::connect_client;

fn dsn(sslmode: &str) -> Option<String> {
    let dsn = std::env::var("FASTEN_TEST_POSTGRES_TLS_DSN").ok().filter(|d| !d.is_empty());
    assert!(
        dsn.is_some() || std::env::var("FASTEN_REQUIRE_POSTGRES").as_deref() != Ok("1"),
        "FASTEN_REQUIRE_POSTGRES=1 but FASTEN_TEST_POSTGRES_TLS_DSN is not set"
    );
    let dsn = dsn?;
    let sep = if !dsn.contains("://") { ' ' } else if dsn.contains('?') { '&' } else { '?' };
    Some(format!("{dsn}{sep}sslmode={sslmode}"))
}

#[test]
fn plaintext_is_refused_by_a_tls_only_server() {
    let Some(dsn) = dsn("disable") else { return };
    let err = connect_client(&dsn).err().expect("a TLS-only server must refuse plaintext").to_string();
    assert!(err.contains("pg_hba.conf") && err.contains("no encryption"), "{err}");
}

#[cfg(feature = "postgres-tls")]
#[test]
fn sslmode_require_connects_over_tls() {
    use fasten_core::{PostgresStore, Row, Store};

    let Some(dsn) = dsn("require") else { return };
    let mut client = connect_client(&dsn).unwrap();
    let ssl: bool = client
        .query_one("SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()", &[])
        .unwrap()
        .get(0);
    assert!(ssl, "connection is not encrypted");

    let table = format!("fasten_tls_{}", std::process::id());
    client.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    let store = PostgresStore::connect(&dsn, &table).unwrap();
    let row = Row {
        wire_version: "1".into(),
        id: "tls-1".into(),
        origin_id: "tls-1".into(),
        timestamp: "2026-01-01T00:00:00.000000Z".into(),
        code: "TLS".into(),
        action: "a".into(),
        severity: "info".into(),
        service_id: "svc".into(),
        source_node_id: "node-t".into(),
        actor: "u".into(),
        actor_kind: "user".into(),
        target: "t".into(),
        category: "c".into(),
        domain: "d".into(),
        method: "sdk".into(),
        request_id: "r".into(),
        detail: serde_json::json!({"k": "v"}),
        ..Default::default()
    };
    store.insert(&row).unwrap();
    let n = store.count(&fasten_core::store::Filter::default());
    drop(store);
    client.batch_execute(&format!("DROP TABLE IF EXISTS {table}")).unwrap();
    assert_eq!(n.unwrap(), 1);
}

#[cfg(not(feature = "postgres-tls"))]
#[test]
fn sslmode_require_is_refused_without_the_tls_feature() {
    let Some(dsn) = dsn("require") else { return };
    let err = connect_client(&dsn).err().expect("require must fail without postgres-tls").to_string();
    assert!(err.contains("postgres-tls"), "{err}");
}
