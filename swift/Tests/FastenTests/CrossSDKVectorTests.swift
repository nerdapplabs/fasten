import XCTest
import CFastenCore
@testable import Fasten

// Rows sealed by Python, Go, JS and Rust (the vector files in spec/ and
// go/) verify in fasten-core as the Swift SDK hands them over, and a
// tampered one breaks. Rows stay JSON text throughout: decoding them would
// change their number tokens.
final class CrossSDKVectorTests: FastenTestCase {

    private static let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()   // FastenTests/
        .deletingLastPathComponent()   // Tests/
        .deletingLastPathComponent()   // swift/
        .deletingLastPathComponent()   // repo root

    private func file(_ path: String) throws -> String {
        String(decoding: try Data(contentsOf: Self.root.appendingPathComponent(path)), as: UTF8.self)
    }

    /// The text of each top-level value of a JSON array or object, with
    /// its key for an object.
    private func members(_ json: String) -> [(key: String?, value: String)] {
        let b = Array(json.utf8)
        var out: [(String?, String)] = []
        var i = 0, depth = 0, start = 0
        var key: String?
        var keyStart = -1
        while i < b.count {
            let c = b[i]
            if c == UInt8(ascii: "\"") {
                let s = i
                i += 1
                while i < b.count, b[i] != UInt8(ascii: "\"") { i += b[i] == UInt8(ascii: "\\") ? 2 : 1 }
                if depth == 1, keyStart == -2 { key = String(decoding: b[(s + 1)..<i], as: UTF8.self); keyStart = s }
                i += 1
                continue
            }
            switch c {
            case UInt8(ascii: "{"), UInt8(ascii: "["):
                depth += 1
                if depth == 1 { start = i + 1; keyStart = b[i] == UInt8(ascii: "{") ? -2 : -1 }
            case UInt8(ascii: ":") where depth == 1:
                start = i + 1
            case UInt8(ascii: ","), UInt8(ascii: "}"), UInt8(ascii: "]"):
                if depth == 1 {
                    let v = String(decoding: b[start..<i], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
                    if !v.isEmpty { out.append((key, v)) }
                    start = i + 1
                    key = nil
                    if keyStart != -1 { keyStart = -2 }
                }
                if c != UInt8(ascii: ",") { depth -= 1 }
            default:
                break
            }
            i += 1
        }
        return out
    }

    private func elements(_ json: String) -> [String] { members(json).map(\.value) }

    private func text(_ row: String, _ key: String) -> String? {
        guard let v = memberText(key, in: row) else { return nil }
        return parseJSON(v) as? String
    }

    /// `row` with member `key` set to the JSON text `value`.
    private func with(_ row: String, _ key: String, _ value: String) -> String {
        var parts = members(row).map { m -> String in
            "\"\(m.key!)\":" + (m.key == key ? value : m.value)
        }
        if memberText(key, in: row) == nil { parts.append("\"\(key)\":\(value)") }
        return "{" + parts.joined(separator: ",") + "}"
    }

    private struct Verified {
        let ok: Bool
        let sealedRows: Int
        let firstBreakAt: Int?
        let reason: String?
    }

    private func verify(_ rows: [String]) throws -> Verified {
        let r = try CoreChain.verify(lines: rows)
        return Verified(ok: r["ok"] as? Bool ?? false, sealedRows: r["sealed_rows"] as? Int ?? -1,
                        firstBreakAt: r["first_break_at"] as? Int, reason: r["reason"] as? String)
    }

    /// `row` read as an `AuditRow` and written back as the SDK writes a row
    /// to a store, without the text it was read from.
    private func viaAuditRow(_ row: String) throws -> String {
        var r = try AuditRow.fromCore(row)
        r.rowJSON = nil
        return try SQLiteStore.rowJSON(r)
    }

    private func seal(prevHash: String, rowJSON: String) throws -> String {
        try coreText { out, err in fasten_chain_seal(prevHash, rowJSON, out, err) }
    }

    private func assertBreaks(_ rows: [String], at seq: Int, _ reason: String,
                              file: StaticString = #filePath, line: UInt = #line) throws {
        let v = try verify(rows)
        XCTAssertFalse(v.ok, "verified, wanted a break at \(seq)", file: file, line: line)
        XCTAssertEqual(v.firstBreakAt, seq, v.reason ?? "", file: file, line: line)
        XCTAssertTrue(v.reason?.contains(reason) ?? false, "\(v.reason ?? "nil") lacks \(reason)",
                      file: file, line: line)
    }

    func testPythonSealedForms() throws {
        let doc = try file("spec/python-sealed-forms.json")
        XCTAssertEqual(text(doc, "current_form"), "2")
        let cases = elements(memberText("cases", in: doc)!)
        XCTAssertEqual(cases.count, 12)
        for c in cases {
            let row = memberText("row", in: c)!
            for r in [row, try viaAuditRow(row)] {
                let v = try verify([r])
                XCTAssertTrue(v.ok && v.sealedRows == 1, "\(text(c, "label") ?? ""): \(v.reason ?? "")")
            }
            try assertBreaks([with(row, "target", #""order/9999""#)], at: 1, "hash mismatch")
        }
    }

    func testSealedForm2Files() throws {
        for (path, n) in [("spec/go-sealed-form2.json", 2), ("spec/go-sealed-numbers.json", 1),
                          ("spec/rust-sealed-form2.json", 4), ("spec/js-sealed-form2.json", 6)] {
            let rows = elements(try file(path))
            XCTAssertEqual(rows.count, n, path)
            for row in rows {
                XCTAssertEqual(text(row, "canonical_form_id"), "2")
                guard memberText("detail", in: row) != "null" else { continue }
                // Sealed again with its salt, fasten-core gives the same hash.
                let again = try seal(prevHash: text(row, "prev_hash")!, rowJSON: row)
                XCTAssertEqual(text(again, "hash"), text(row, "hash"), path)
            }
            // JSONDecoder refuses the unpaired surrogate in JS's detail, so
            // those rows are not read as AuditRow.
            let sets = path.contains("js-") ? [rows] : [rows, try rows.map(viaAuditRow)]
            for set in sets {
                let v = try verify(set)
                XCTAssertTrue(v.ok, "\(path): \(v.reason ?? "")")
                XCTAssertEqual(v.sealedRows, n, path)
            }
            var tampered = rows
            tampered[0] = with(rows[0], "detail", #"{"half":76.5}"#)
            try assertBreaks(tampered, at: 1, "detail does not match its commitment")
        }
    }

    func testGoXlangForm2WithTampering() throws {
        let cases = elements(try file("go/xlang_form2.json"))
        XCTAssertEqual(cases.count, 4)
        for c in cases {
            let row = memberText("row", in: c)!
            XCTAssertTrue(try verify([row]).ok, text(c, "label") ?? "")
            guard memberText("detail", in: row) != "null" else { continue }
            try assertBreaks([with(row, "detail", #"{"qty":999,"sku":"STOLEN"}"#)], at: 1,
                             "detail does not match its commitment")
            try assertBreaks([with(row, "detail_salt", "null")], at: 1, "detail_salt is missing")
        }
    }

    func testJSStdoutLines() throws {
        let lines = try file("spec/js-sealed-stdout.jsonl").split(separator: "\n").map(String.init)
        XCTAssertEqual(lines.count, 12)
        let v = try verify(lines)
        XCTAssertTrue(v.ok, v.reason ?? "")
        XCTAssertEqual(v.sealedRows, 6)
    }

    // The row with the detail values SDKs have rendered differently, sealed
    // with Python's salt, has the hash Python's chain.seal gives it.
    func testComputesThePythonHash() throws {
        let row = #"{"wire_version": "1", "id": "evt-1", "origin_id": "evt-1", "monotonic_seq": 1, "#
            + #""timestamp": "2026-06-15T10:30:41.000000Z", "code": "ORDER_PLACED", "action": "create", "#
            + #""severity": "info", "service_id": "gateway", "source_node_id": "node-1", "#
            + #""tenant_id": "ténant", "actor": "alice", "actor_kind": "user", "target": "order/😀", "#
            + #""category": "order", "domain": "sales", "method": "http", "request_id": "req-1", "#
            + #""detail": {"whole": 75.0, "tiny": 5e-5, "big": 1e16, "bigint": 12345678901234567890, "#
            + #""neg": -0.0, "text": "café ✓ <&>", "del": "a\u007fb", "nested": {"l": [1, 2.5, null, true]}}, "#
            + #""detail_salt": ""# + String(repeating: "cd", count: 32) + #""}"#
        let sealed = try seal(prevHash: "genesis", rowJSON: row)
        XCTAssertEqual(text(sealed, "hash"), "83308165fea44c3454672df0845679fb19d6d7878ad3ba71867dd9b2dd6e65f0")
        XCTAssertTrue(try verify([sealed]).ok)
    }

    // The two spec §6 vectors, Python-sealed form "1" rows with the hashes
    // the spec lists. Nothing seals form "1" now, so the hash is checked by
    // fasten-core recomputing it on verify, for the row as Python wrote it
    // and as the Swift SDK writes it back.
    static let specBaseHash = "cbf5a1ee4bb7baeb0b433bedfa60434bdea42627b9671183895970bbff02f9ac"
    static let specFloatHash = "512021c690ddfd2077192cb6d75921ea36d35b3270a12fdf91888d5ffabcf54b"

    func testSpecVectors() throws {
        let base = #"{"wire_version": "1", "id": "evt-abc123", "origin_id": "evt-abc123", "monotonic_seq": 1, "#
            + #""timestamp": "2026-06-15T10:30:45.123456Z", "code": "ORDER_PLACED", "action": "create", "#
            + #""severity": "info", "service_id": "gateway", "source_node_id": "node-1", "tenant_id": "tenant-x", "#
            + #""actor": "alice", "actor_kind": "user", "target": "order/42", "category": "order", "#
            + #""domain": "sales", "method": "http", "request_id": "req-xyz", "#
            + #""detail": {"qty": 3, "sku": "WIDGET"}, "prev_hash": "genesis", "hash": ""#
            + Self.specBaseHash + #""}"#
        let float = #"{"id": "evt-float-vec", "origin_id": "evt-float-vec", "monotonic_seq": 1, "#
            + #""timestamp": "2026-06-15T10:30:45+00:00", "code": "SETPOINT_WRITE", "action": "write", "#
            + #""severity": "info", "service_id": "event-engine", "source_node_id": "node-1", "tenant_id": "acme", "#
            + #""actor": "event-engine", "actor_kind": "service", "target": "connector-opcua-01/ns=2;s=Valve", "#
            + #""category": "actuation", "domain": "control", "method": "sdk", "request_id": "req-float-1", "#
            + #""detail": {"setpoint": 75.0, "tolerance": 12.5, "retries": 7}, "wire_version": "1", "#
            + #""shipped_at": null, "canonical_form_id": "1", "prev_hash": "genesis", "hash": ""#
            + Self.specFloatHash + #""}"#
        for (label, row) in [("base", base), ("whole-number float", float)] {
            for r in [row, try viaAuditRow(row)] {
                let v = try verify([r])
                XCTAssertTrue(v.ok && v.sealedRows == 1, "\(label): \(v.reason ?? "")")
            }
            try assertBreaks([with(row, "target", #""order/9999""#)], at: 1, "hash mismatch")
            try assertBreaks([with(row, "detail", #"{"qty": 4, "sku": "WIDGET"}"#)], at: 1, "hash mismatch")
        }
        // 75 is another detail than 75.0.
        try assertBreaks([with(float, "detail", #"{"setpoint": 75, "tolerance": 12.5, "retries": 7}"#)],
                         at: 1, "hash mismatch")
    }
}
