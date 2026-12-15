#if !os(Windows)
import Foundation
import XCTest
@testable import Fasten

/// Under the usual 022 umask SQLite alone would create these files 0644.
final class SQLiteFileModeTests: FastenTestCase {
    private var dir: URL!

    override func setUpWithError() throws {
        dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("fasten-mode-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: dir)
    }

    private func mode(_ path: String) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: path)
        return (attrs[.posixPermissions] as! NSNumber).intValue
    }

    func testNewFileAndItsWALAre0600() throws {
        let path = dir.appendingPathComponent("audit.db").path
        let store = try SQLiteStore(path: path)
        defer { store.close() }
        try store.insert(AuditRow(
            wireVersion: "1", id: "evt-mode", originID: "evt-mode", monotonicSeq: 0,
            timestamp: canonicalTS(Date()), code: "TEST", action: "test", severity: "info",
            serviceID: "svc", sourceNodeID: "node", tenantID: nil, actor: "svc",
            actorKind: "service", target: "res", category: "test", domain: "test",
            method: "sdk", requestID: "req", detail: [:], shippedAt: nil,
            prevHash: "", hash: ""))
        XCTAssertEqual(try mode(path), 0o600)
        XCTAssertEqual(try mode(path + "-wal"), 0o600)
        XCTAssertEqual(try mode(path + "-shm"), 0o600)
    }

    func testExistingFileKeepsItsMode() throws {
        let path = dir.appendingPathComponent("audit.db").path
        XCTAssertTrue(FileManager.default.createFile(
            atPath: path, contents: nil, attributes: [.posixPermissions: 0o644]))
        _ = try SQLiteStore(path: path)
        XCTAssertEqual(try mode(path), 0o644)
    }

    func testDanglingSymlinkTargetIs0600() throws {
        let target = dir.appendingPathComponent("target.db").path
        let link = dir.appendingPathComponent("link.db").path
        try FileManager.default.createSymbolicLink(atPath: link, withDestinationPath: target)
        _ = try SQLiteStore(path: link)
        XCTAssertEqual(try mode(target), 0o600)
    }

    func testFileURIIs0600() throws {
        let path = dir.appendingPathComponent("my audit.db").path
        let uri = "file://" + path.replacingOccurrences(of: " ", with: "%20") + "?cache=private"
        _ = try SQLiteStore(path: uri)
        XCTAssertEqual(try mode(path), 0o600)
    }

    func testReadOnlyFileURICreatesNothing() throws {
        let path = dir.appendingPathComponent("audit.db").path
        XCTAssertThrowsError(try SQLiteStore(path: "file:\(path)?mode=ro"))
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testFileURIWithoutAFileToCreateCreatesNothing() throws {
        let path = dir.appendingPathComponent("audit.db").path
        _ = try? SQLiteStore(path: "file:\(path)?vfs=memdb")
        XCTAssertFalse(FileManager.default.fileExists(atPath: path))
    }

    func testFileURIKeepsAnInvalidEscape() throws {
        let path = dir.appendingPathComponent("a%zz%+fb.db").path
        _ = try SQLiteStore(path: "file:\(path)")
        XCTAssertEqual(try mode(path), 0o600)
    }

    func testFileURIPathEndsAtNUL() throws {
        _ = try SQLiteStore(path: "file:\(dir.path)/a%00x.db")
        XCTAssertEqual(try mode(dir.appendingPathComponent("a").path), 0o600)
    }

    // Some SQLite versions create an empty file for immutable=1 themselves,
    // with the umask; the store must not create one 0600 first.
    func testFileURIImmutableForms() throws {
        for (value, creates) in [("1", false), ("TRUE", false), ("7", false), ("0", true), ("off", true)] {
            let path = dir.appendingPathComponent("immutable-\(value).db").path
            _ = try? SQLiteStore(path: "file:\(path)?immutable=\(value)")
            if creates {
                XCTAssertEqual(try mode(path), 0o600, value)
            } else if FileManager.default.fileExists(atPath: path) {
                XCTAssertNotEqual(try mode(path), 0o600, value)
            }
        }
    }

    /// %FF is not UTF-8. macOS refuses such a name; Linux stores the raw byte.
    func testFileURINonUTF8NameIsNotReplaced() throws {
        let store = try? SQLiteStore(path: "file:\(dir.path)/a%FFb.db")
        XCTAssertFalse(FileManager.default.fileExists(
            atPath: dir.appendingPathComponent("a\u{FFFD}b.db").path))
        guard let store else { return }
        let raw = Array(dir.path.utf8) + Array("/a".utf8) + [0xFF] + Array("b.db".utf8)
        func withRaw<T>(_ suffix: String, _ body: (UnsafePointer<CChar>) -> T) -> T {
            (raw + Array(suffix.utf8) + [0]).withUnsafeBufferPointer {
                $0.withMemoryRebound(to: CChar.self) { body($0.baseAddress!) }
            }
        }
        var st = stat()
        XCTAssertEqual(withRaw("") { stat($0, &st) }, 0)
        XCTAssertEqual(Int(st.st_mode) & 0o777, 0o600)
        // Linux Foundation traps on a non-UTF-8 name, so tearDown's
        // removeItem must find none of these files, the WAL ones included.
        store.close()
        for suffix in ["", "-wal", "-shm", "-journal"] {
            _ = withRaw(suffix) { unlink($0) }
        }
    }
}
#endif
