import Foundation
import XCTest
@testable import Fasten

// A row Swift encodes itself carries tenant_id, null when unset, as every
// SDK writes it (spec/row-schema.json).
final class WireJSONTests: FastenTestCase {
    private let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.outputFormatting = [.sortedKeys]
        return e
    }()

    private func row(tenant: String?, detail: [String: AnyCodable],
                     storedDetailJSON: String? = nil) -> AuditRow {
        AuditRow(wireVersion: "1", id: "evt-1", originID: "evt-1", monotonicSeq: 0,
                 timestamp: "2026-06-15T10:30:00.000000Z", code: "USER_CREATED",
                 action: "create", severity: "info", serviceID: "svc", sourceNodeID: "node",
                 tenantID: tenant, actor: "a", actorKind: "user", target: "t",
                 category: "account", domain: "user", method: "sdk", requestID: "req",
                 detail: detail, shippedAt: nil, prevHash: "", hash: "",
                 storedDetailJSON: storedDetailJSON)
    }

    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    // A "timestamp" key in the detail must not be taken for the row's. "a"
    // sorts before it, so the detail holds ,"timestamp": too.
    private func assertNullTenant(_ text: String) throws {
        let obj = try object(text)
        XCTAssertTrue(obj["tenant_id"] is NSNull, text)
        XCTAssertEqual((obj["detail"] as? [String: Any])?["timestamp"] as? String, "x")
        XCTAssertEqual(obj["timestamp"] as? String, "2026-06-15T10:30:00.000000Z")
        XCTAssertEqual(text.components(separatedBy: "\"tenant_id\"").count, 2, text)
    }

    func testANilTenantIsNullOnTheLine() throws {
        let detail = ["a": AnyCodable(1), "timestamp": AnyCodable("x")]
        try assertNullTenant(try wireJSON(row(tenant: nil, detail: detail), encoder: encoder))
    }

    func testANilTenantIsNullBesideAStoredDetail() throws {
        let stored = row(tenant: nil, detail: [:], storedDetailJSON: #"{"a":1,"timestamp":"x"}"#)
        try assertNullTenant(try wireJSON(stored, encoder: encoder))
    }

    func testASetTenantIsWrittenOnce() throws {
        let text = try wireJSON(row(tenant: "t-1", detail: [:]), encoder: encoder)
        XCTAssertEqual(try object(text)["tenant_id"] as? String, "t-1")
        XCTAssertEqual(text.components(separatedBy: "\"tenant_id\"").count, 2, text)
    }

    func testARedactedRowDecodesAndWritesItsDetailBackAsNull() throws {
        let line = try wireJSON(row(tenant: nil, detail: [:]), encoder: encoder)
            .replacingOccurrences(of: #""detail":{}"#, with: #""detail":null"#)
        let decoded = try JSONDecoder().decode(AuditRow.self, from: Data(line.utf8))
        XCTAssertTrue(decoded.detail.isEmpty)
        let text = try wireJSON(decoded, encoder: encoder)
        XCTAssertTrue(try object(text)["detail"] is NSNull, text)
    }

    func testADecodedDetailIsWrittenAsAnObject() throws {
        let line = try wireJSON(row(tenant: "t-1", detail: [:]), encoder: encoder)
        let decoded = try JSONDecoder().decode(AuditRow.self, from: Data(line.utf8))
        XCTAssertEqual(decoded.tenantID, "t-1")
        let text = try wireJSON(decoded, encoder: encoder)
        XCTAssertEqual((try object(text)["detail"] as? [String: Any])?.count, 0, text)
    }

    func testARowWithoutDetailDoesNotDecode() throws {
        var obj = try object(try wireJSON(row(tenant: nil, detail: [:]), encoder: encoder))
        obj["detail"] = nil
        let data = try JSONSerialization.data(withJSONObject: obj)
        XCTAssertThrowsError(try JSONDecoder().decode(AuditRow.self, from: data))
    }
}
