// fasten_store_postgres.hpp: PostgreSQL audit store for fasten.hpp, held by
// fasten-core (libfasten_core), which every fasten.hpp program links.
//
// Usage:
//   #include "fasten.hpp"
//   #include "fasten_store_postgres.hpp"
//
//   fasten::PostgresStore store("host=localhost user=app dbname=audit");
//   fasten::set_audit_sink(store.sink());
//   fasten::init({"svc", "node"});
//   fasten::ShutdownGuard guard;  // after store: shuts down before it goes

#pragma once
#ifndef FASTEN_STORE_POSTGRES_HPP
#define FASTEN_STORE_POSTGRES_HPP

#include <string>

#include "fasten.hpp"

namespace fasten {

/// The audit table in PostgreSQL: fasten-core's PostgreSQL store, the same
/// table every SDK's PostgreSQL store uses. A row with monotonic_seq 0 (what
/// emit() returns) gets the node's next seq and is sealed into the node's
/// hash chain in the insert's transaction, under the node's lock (spec
/// §2.1). The store holds up to 4 connections and connects again when one
/// is lost.
class PostgresStore : public detail_::CoreAuditStore {
public:
    /// `conninfo`: libpq-style "host=localhost user=app dbname=audit" or
    ///             "postgresql://app@localhost/audit". `sslmode=verify-full`
    ///             checks the server's certificate and host name.
    /// `table`:    "audit_log" or schema-qualified "audit.audit_log". Each
    ///             part must match [A-Za-z_][A-Za-z0-9_]*; std::invalid_argument
    ///             otherwise.
    explicit PostgresStore(const std::string& conninfo,
                           const std::string& table = "audit_log")
        : CoreAuditStore("PostgresStore", "postgres", conninfo, table, nullptr) {}
};

}  // namespace fasten

#endif  // FASTEN_STORE_POSTGRES_HPP
