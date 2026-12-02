import Foundation
import XCTest

/// Base class for every test case here.
///
/// On Linux, XCTest runs each test's async `setUp` and `tearDown` on the
/// concurrency pool and sleeps the main run loop until they finish. The
/// wakeup that ends that sleep is sometimes lost, so the run hangs
/// between two tests with every thread idle; the drainer tests, the
/// longest, hit it on about half of runs. A main-queue timer wakes the run
/// loop every 100ms, so a lost wakeup costs that much instead.
class FastenTestCase: XCTestCase {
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
