import Foundation
import XCTest
import CFastenCore

/// Raw SQL on a store's file through the `sqlite3` command-line tool, in its
/// own process. fasten-core carries its own SQLite, and a second SQLite
/// library in this process would drop the store's POSIX locks when it closed
/// the file, so the tests never link one.
enum SQLiteCLI {
    static let executable = "/usr/bin/sqlite3"

    /// Runs `sql` on `path` and returns each result row, columns as text and
    /// SQL NULL as "NULL".
    @discardableResult
    static func run(_ path: String, _ sql: String) throws -> [[String]] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = ["-batch", "-ascii", "-nullvalue", "NULL", path]
        let input = Pipe(), output = Pipe(), errors = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = errors
        try process.run()
        input.fileHandleForWriting.write(Data(".timeout 5000\n\(sql)\n".utf8))
        input.fileHandleForWriting.closeFile()
        let out = output.fileHandleForReading.readDataToEndOfFile()
        let err = errors.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw FastenTestError("sqlite3 exited \(process.terminationStatus): "
                                  + String(decoding: err, as: UTF8.self))
        }
        return String(decoding: out, as: UTF8.self)
            .split(separator: "\u{1E}", omittingEmptySubsequences: false)
            .filter { !$0.isEmpty }
            .map { $0.split(separator: "\u{1F}", omittingEmptySubsequences: false).map(String.init) }
    }
}

/// A `sqlite3` process holding an exclusive transaction on a file until
/// `release()`, so the store's writes wait and then fail as busy.
final class SQLiteLockHolder {
    private let process = Process()
    private let input = Pipe()

    init(_ path: String) throws {
        process.executableURL = URL(fileURLWithPath: SQLiteCLI.executable)
        process.arguments = ["-batch", path]
        process.standardInput = input
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        // The shell runs .system only once BEGIN EXCLUSIVE has returned, and
        // the marker file does not depend on how the shell buffers output.
        let marker = path + ".locked-\(UUID().uuidString)"
        input.fileHandleForWriting.write(
            Data(".timeout 5000\nBEGIN EXCLUSIVE;\n.system touch \(marker)\n".utf8))
        let deadline = Date().addingTimeInterval(10)
        while !FileManager.default.fileExists(atPath: marker) {
            guard Date() < deadline, process.isRunning else {
                release()
                throw FastenTestError("sqlite3 did not take the lock on \(path)")
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
        try? FileManager.default.removeItem(atPath: marker)
    }

    func release() {
        guard process.isRunning else { return }
        input.fileHandleForWriting.write(Data("COMMIT;\n".utf8))
        input.fileHandleForWriting.closeFile()
        process.waitUntilExit()
    }

    deinit { release() }
}

struct FastenTestError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

/// fasten-core's own verifier and chain reader, called straight over its C ABI.
enum CoreChain {
    /// `fasten_chain_verify` on a JSON array of rows, as one whole chain per node.
    static func verify(rowsJSON: String) throws -> [String: Any] {
        let text = try call { out, err in fasten_chain_verify(rowsJSON, nil, 0, out, err) }
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    /// Joins stdout lines, each one JSON object, into one array.
    static func verify(lines: [String]) throws -> [String: Any] {
        try verify(rowsJSON: "[" + lines.joined(separator: ",") + "]")
    }

    /// Every row of the table as it was hashed, read through a read-only
    /// fasten-core handle of its own.
    static func chainRows(path: String, table: String = "audit_log") throws -> String {
        var h: OpaquePointer?
        _ = try call { _, err in fasten_store_connect_readonly("sqlite", path, table, &h, err) }
        defer { fasten_store_close(h) }
        return try call { out, err in fasten_store_chain_rows(h, nil, out, err) }
    }

    private static func call(
        _ body: (UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>, UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>) -> FastenErrorCode
    ) throws -> String {
        var out: UnsafeMutablePointer<CChar>?
        var err: UnsafeMutablePointer<CChar>?
        let rc = body(&out, &err)
        defer {
            fasten_store_free_str(out)
            fasten_store_free_str(err)
        }
        guard rc.rawValue == 0 else {
            throw FastenTestError("fasten-core error \(rc.rawValue): "
                                  + (err.map { String(cString: $0) } ?? ""))
        }
        return out.map { String(cString: $0) } ?? ""
    }
}
