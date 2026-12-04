import Foundation
import XCTest

/// Base class for every test case here, as FastenTestCase is in the SDK.
///
/// On Linux, XCTest runs each test's async `setUp` and `tearDown` on the
/// concurrency pool and sleeps the main run loop until they finish. The
/// wakeup that ends that sleep is sometimes lost, so the run hangs between
/// two tests with every thread idle. A main-queue timer wakes the run loop
/// every 100ms, so a lost wakeup costs that much instead.
class FastenStoreTestCase: XCTestCase {
    #if os(Linux)
    private static let mainRunLoopTimer: DispatchSourceTimer = {
        let timer = DispatchSource.makeTimerSource(queue: .main)
        timer.schedule(deadline: .now(), repeating: .milliseconds(100))
        timer.setEventHandler {}
        timer.resume()
        return timer
    }()

    override class func setUp() {
        super.setUp()
        _ = mainRunLoopTimer
    }
    #endif
}

final class FastenStoreTestCaseTests: FastenStoreTestCase {
    /// A class that inherits XCTestCase directly gets no timer when it runs
    /// alone or sorts first, so the hang could come back there unnoticed.
    func testEveryTestClassInheritsFastenStoreTestCase() throws {
        let dir = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        let direct = try NSRegularExpression(
            pattern: #"\bclass\s+\w+(<[^>]*>)?\s*:\s*(XCTest\.)?XCTestCase\b"#)
        var offenders: [String] = []
        for name in try FileManager.default.contentsOfDirectory(atPath: dir.path)
        where name.hasSuffix(".swift") && name != "FastenStoreTestCase.swift" {
            let text = try String(contentsOf: dir.appendingPathComponent(name), encoding: .utf8)
            for line in text.split(separator: "\n") {
                let s = String(line)
                if direct.firstMatch(in: s, range: NSRange(s.startIndex..., in: s)) != nil {
                    offenders.append("\(name): \(s.trimmingCharacters(in: .whitespaces))")
                }
            }
        }
        XCTAssertEqual(offenders, [], "inherit FastenStoreTestCase, not XCTestCase")
    }
}
