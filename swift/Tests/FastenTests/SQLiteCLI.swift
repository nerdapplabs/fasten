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
        let r = try ChildProcess.run(
            executable, ["-batch", "-ascii", "-nullvalue", "NULL", path],
            input: ".timeout 5000\n\(sql)\n")
        guard r.status == 0 else {
            throw FastenTestError("sqlite3 exited \(r.status): " + String(decoding: r.errors, as: UTF8.self))
        }
        return String(decoding: r.output, as: UTF8.self)
            .split(separator: "\u{1E}", omittingEmptySubsequences: false)
            .filter { !$0.isEmpty }
            .map { $0.split(separator: "\u{1F}", omittingEmptySubsequences: false).map(String.init) }
    }
}

/// A child process that cannot hang the test run. Its input is written and
/// its output drained on threads of their own, so neither side blocks on a
/// full pipe, and its exit is polled against a deadline. `waitUntilExit()`
/// is not used: on Linux it spins the calling thread's run loop, which is
/// the main run loop in a test, the one whose wakeups XCTest has lost (see
/// FastenTestCase).
enum ChildProcess {
    struct Result {
        let status: Int32
        let output: Data
        let errors: Data
    }

    static func run(_ executable: String, _ arguments: [String], input: String,
                    timeout: TimeInterval = 30) throws -> Result {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()

        let done = DispatchGroup()
        let box = Box()
        DispatchQueue.global().async(group: done) {
            stdin.fileHandleForWriting.write(Data(input.utf8))
            stdin.fileHandleForWriting.closeFile()
        }
        DispatchQueue.global().async(group: done) {
            box.set(output: stdout.fileHandleForReading.readDataToEndOfFile())
        }
        DispatchQueue.global().async(group: done) {
            box.set(errors: stderr.fileHandleForReading.readDataToEndOfFile())
        }
        try waitForExit(process, timeout: timeout, what: executable)
        guard done.wait(timeout: .now() + timeout) == .success else {
            throw FastenTestError("\(executable): its output did not end within \(timeout)s")
        }
        return Result(status: process.terminationStatus, output: box.output, errors: box.errors)
    }

    /// Polls until `process` exits; past `timeout` it is killed and this throws.
    static func waitForExit(_ process: Process, timeout: TimeInterval, what: String) throws {
        let deadline = Date().addingTimeInterval(timeout)
        while process.isRunning {
            guard Date() < deadline else {
                process.terminate()
                throw FastenTestError("\(what) still running after \(timeout)s; killed")
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
    }

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var out = Data(), err = Data()
        var output: Data { lock.lock(); defer { lock.unlock() }; return out }
        var errors: Data { lock.lock(); defer { lock.unlock() }; return err }
        func set(output: Data) { lock.lock(); out = output; lock.unlock() }
        func set(errors: Data) { lock.lock(); err = errors; lock.unlock() }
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
        try? ChildProcess.waitForExit(process, timeout: 10, what: "sqlite3 lock holder")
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
