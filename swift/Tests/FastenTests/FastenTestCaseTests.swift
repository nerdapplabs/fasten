import Foundation
import XCTest

final class FastenTestCaseTests: FastenTestCase {
    /// A test class that inherits XCTestCase directly gets no main-queue
    /// timer when it runs alone (`--filter`) or sorts ahead of every
    /// FastenTestCase class, so the Linux hang can come back there unnoticed.
    func testEveryTestClassInheritsFastenTestCase() throws {
        let tests = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
        let direct = try NSRegularExpression(
            pattern: #"\bclass\s+\w+(<[^>]*>)?\s*:\s*(XCTest\.)?XCTestCase\b"#)
        var scanned = 0
        var offenders: [String] = []
        let files = FileManager.default.enumerator(at: tests, includingPropertiesForKeys: nil)
        while let file = files?.nextObject() as? URL {
            guard file.pathExtension == "swift" else { continue }
            scanned += 1
            if file.lastPathComponent == "FastenTestCase.swift" { continue }
            let text = try String(contentsOf: file, encoding: .utf8)
            for line in text.split(separator: "\n") {
                let s = String(line)
                if direct.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil {
                    offenders.append("\(file.lastPathComponent): \(s.trimmingCharacters(in: .whitespaces))")
                }
            }
        }
        XCTAssertGreaterThan(scanned, 1, "no test sources found under \(tests.path)")
        XCTAssertEqual(offenders, [], "inherit FastenTestCase, not XCTestCase")
    }
}
