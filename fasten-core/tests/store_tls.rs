//! A Postgres that accepts only TLS: `sslmode=require` connects over TLS
//! and a store works on it, and refuses an untrusted certificate or one that
//! does not name the address; a plaintext connection is refused with the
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

// The error and each cause, which carry the TLS library's reason.
#[cfg(feature = "postgres-tls")]
fn reasons(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        out += &format!(": {c}");
        cause = c.source();
    }
    out
}

// The certificate names the server's host name only, so its address fails
// the host check.
#[cfg(feature = "postgres-tls")]
#[test]
fn sslmode_require_refuses_an_address_the_certificate_does_not_name() {
    use std::net::ToSocketAddrs;

    let Some(dsn) = dsn("require") else { return };
    let config: pg::Config = dsn.parse().unwrap();
    let pg::config::Host::Tcp(host) = &config.get_hosts()[0] else { panic!("needs a TCP host") };
    let port = config.get_ports().first().copied().unwrap_or(5432);
    let ip = (host.as_str(), port).to_socket_addrs().unwrap().find(|a| a.is_ipv4()).unwrap().ip();
    let by_ip = dsn.replacen(&format!("@{host}"), &format!("@{ip}"), 1);
    assert_ne!(by_ip, dsn, "the test needs a URL DSN with a user");
    let err = reasons(&connect_client(&by_ip).err().expect("an address not in the certificate must be refused"));
    assert!(err.contains("IP address mismatch"), "{err}");
}

// SSL_CERT_FILE trusts the certificate and the TLS library reads it once per
// process, so this test runs again in a child process without it.
#[cfg(feature = "postgres-tls")]
#[test]
fn sslmode_require_refuses_an_untrusted_certificate() {
    const NAME: &str = "sslmode_require_refuses_an_untrusted_certificate";
    let Some(dsn) = dsn("require") else { return };
    if std::env::var_os("FASTEN_TLS_UNTRUSTED_CHILD").is_none() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1"])
            .env("FASTEN_TLS_UNTRUSTED_CHILD", "1")
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}{}", String::from_utf8_lossy(&out.stderr));
        return;
    }
    let err = reasons(&connect_client(&dsn).err().expect("an untrusted certificate must be refused"));
    assert!(err.contains("certificate verify failed") && err.contains("self-signed"), "{err}");
}

#[cfg(not(feature = "postgres-tls"))]
#[test]
fn sslmode_require_is_refused_without_the_tls_feature() {
    let Some(dsn) = dsn("require") else { return };
    let err = connect_client(&dsn).err().expect("require must fail without postgres-tls").to_string();
    assert!(err.contains("postgres-tls"), "{err}");
}
