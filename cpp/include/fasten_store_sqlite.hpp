// fasten_store_sqlite.hpp: SQLite audit store for fasten.hpp, held by
// fasten-core (libfasten_core), which every fasten.hpp program links.
//
// Usage:
//   #include "fasten.hpp"
//   #include "fasten_store_sqlite.hpp"
//
//   fasten::SqliteStore store("path/to/audit.db");
//   fasten::set_audit_sink(store.sink());
//   fasten::init({"svc", "node"});
//   fasten::ShutdownGuard guard;  // after store: shuts down before it goes
//
// fasten-core carries its own SQLite. Do not open the same database file
// with another SQLite library in this process, such as the system
// libsqlite3: two SQLite libraries in one process do not see each other's
// file locks, so a write can land under another's read and corrupt the
// file. Read it from another process, or through this store.

#pragma once
#ifndef FASTEN_STORE_SQLITE_HPP
#define FASTEN_STORE_SQLITE_HPP

#include <string>

#include "fasten.hpp"

namespace fasten {

/// The audit table in a SQLite file: fasten-core's SQLite store, the same
/// table every SDK's SQLite store uses. A row with monotonic_seq 0 (what
/// emit() returns) gets the node's next seq and is sealed into the node's
/// hash chain in the insert's transaction (spec §2.1).
class SqliteStore : public detail_::CoreAuditStore {
public:
    /// Open or create the database at `path` (a file path, a `file:` URI
    /// or ":memory:") and create the audit table and indexes if missing. A
    /// new database file is created owner-only (0600) on POSIX systems.
    ///
    /// `table`: must match [A-Za-z_][A-Za-z0-9_]*; std::invalid_argument
    ///          otherwise.
    /// `wal`:   WAL journal mode (default true). Ignored for ":memory:".
    explicit SqliteStore(const std::string& path,
                         const std::string& table = "audit_log",
                         bool wal = true)
        : CoreAuditStore("SqliteStore", "sqlite", path, table, wal ? nullptr : "{\"wal\":false}") {}
};

}  // namespace fasten

#endif  // FASTEN_STORE_SQLITE_HPP
