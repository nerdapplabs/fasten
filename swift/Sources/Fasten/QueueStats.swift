import Foundation

/// A snapshot of the audit queue, as `Fasten.queueStats()` returns it
/// (spec drainer-conformance §5). Read from fasten-core's queue.
public struct QueueStats: Decodable, Sendable, Equatable {
    /// Occupied slots: queued and in flight.
    public let depth: Int
    public let capacity: Int
    /// Peak depth since the queue started.
    public let highWater: Int
    /// Rows stored.
    public let drainedTotal: Int
    /// Consecutive failed inserts in the current burst; 0 when healthy.
    public let retryCountActive: Int
    /// Backoff left before the next retry, in seconds; 0 when not backing off.
    public let inBackoffSeconds: Double
    /// The latest insert failure, nil when healthy.
    public let lastError: String?
    public let deadLetteredTotal: Int
    /// Rows in the dead-letter ring, which keeps the latest 10.
    public let deadLetterDepth: Int
    /// "block" when emit waits for a slot on a full queue.
    public let capacitySemantics: String
    /// Rows reported with audit_drain_lost_at_stop.
    public let lostTotal: Int
    /// Rows dead-lettered or lost at stop.
    public let unstoredTotal: Int
    /// Sys events the queue dropped while none were taken.
    public let eventsDropped: Int
    /// Rows stored, dead-lettered or lost at stop whose events have gone out.
    public let finishedTotal: Int

    enum CodingKeys: String, CodingKey {
        case depth, capacity
        case highWater = "high_water"
        case drainedTotal = "drained_total"
        case retryCountActive = "retry_count_active"
        case inBackoffSeconds = "in_backoff_seconds"
        case lastError = "last_error"
        case deadLetteredTotal = "dead_lettered_total"
        case deadLetterDepth = "dead_letter_depth"
        case capacitySemantics = "capacity_semantics"
        case lostTotal = "lost_total"
        case unstoredTotal = "unstored_total"
        case eventsDropped = "events_dropped"
        case finishedTotal = "finished_total"
    }
}
