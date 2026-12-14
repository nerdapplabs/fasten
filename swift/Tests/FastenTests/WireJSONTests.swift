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

    private func row(tenant: String?, detail: [String: AnyCodable]) -> AuditRow {
        AuditRow(wireVersion: "1", id: "evt-1", originID: "evt-1", monotonicSeq: 0,
                 timestamp: "2026-06-15T10:30:00.000000Z", code: "USER_CREATED",
                 action: "create", severity: "info", serviceID: "svc", sourceNodeID: "node",
                 tenantID: tenant, actor: "a", actorKind: "user", target: "t",
                 category: "account", domain: "user", method: "sdk", requestID: "req",
                 detail: detail, shippedAt: nil, prevHash: "", hash: "")
    }

    private func object(_ text: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    func testANilTenantIsNullOnTheLine() throws {
        // A "timestamp" key in the detail must not be taken for the row's.
        let text = try wireJSON(row(tenant: nil, detail: ["timestamp": AnyCodable("x")]),
                                encoder: encoder)
        let obj = try object(text)
        XCTAssertTrue(obj["tenant_id"] is NSNull, text)
        XCTAssertEqual((obj["detail"] as? [String: Any])?["timestamp"] as? String, "x")
        XCTAssertEqual(obj["timestamp"] as? String, "2026-06-15T10:30:00.000000Z")
        XCTAssertEqual(text.components(separatedBy: "\"tenant_id\"").count, 2, text)
    }

    func testASetTenantIsWrittenOnce() throws {
        let text = try wireJSON(row(tenant: "t-1", detail: [:]), encoder: encoder)
        XCTAssertEqual(try object(text)["tenant_id"] as? String, "t-1")
        XCTAssertEqual(text.components(separatedBy: "\"tenant_id\"").count, 2, text)
    }
}
