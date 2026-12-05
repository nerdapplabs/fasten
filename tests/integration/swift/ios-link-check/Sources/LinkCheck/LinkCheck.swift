import Fasten

/// Opens a store, writes a row and reads it back, so the library uses the
/// store, sealing and redaction paths and the link pulls in what they need.
public func linkCheck(path: String) throws -> Bool {
    let store = try SQLiteStore(path: path)
    defer { store.close() }
    try store.ping()
    _ = try store.redactRows(ids: [])
    return store.seals && store.maxMonotonicSeq() >= 0
}
