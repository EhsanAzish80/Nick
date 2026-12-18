import Security
import XCTest
import Darwin
@testable import Nick

final class CredentialStormTests: XCTestCase {
    func testDistributionFailureRetriesWithoutGrantingTrust() {
        let transient = DistributionVerdict(status: -1, checkedAt: 10)
        XCTAssertEqual(transient.cached(at: 14), false)
        XCTAssertNil(transient.cached(at: 15))
        let denied = DistributionVerdict(status: errSecCSReqFailed, checkedAt: 10)
        XCTAssertEqual(denied.cached(at: 69), false)
        XCTAssertNil(denied.cached(at: 70))
        XCTAssertEqual(DistributionVerdict(status: 0, checkedAt: 10).cached(at: 90), true)
    }

    private func key(path: String = "/fixture/Cookies", actor: UInt8 = 1, inode: UInt64 = 1, uid: UInt32 = 501) -> CredentialObservationGate.Key {
        var s = stat(); s.st_ino = inode
        return .init(actorAudit: Data([actor]), actorHash: Data([2]), actorPath: "/fixture/reader", signingID: "fixture.reader", teamID: "TEAM",
            codeFlags: 1, responsibleAudit: Data([3]), parentAudit: Data([4]), path: path,
            file: Nick.FileIdentity(stat: s), owner: uid, store: "fixture")
    }
    func testHelperCookieStormChecksCacheBeforeContainingAppTrustWork() {
        let cache = HelperContainingAppCache()
        var trustCalls = 0
        var stampCalls = 0
        let identity = CredentialAccessPolicy.ValidatedIdentity(bundleID: "com.anthropic.claudefordesktop",
            teamID: "Q6L2SF6YDW", signingValidated: true, isApplePlatform: false)
        for _ in 0..<60_000 {
            let result = cache.identity(helperHash: Data([1]), appPath: "/Applications/Claude.app", now: 1,
                stamp: { _ in stampCalls += 1; return "unchanged" }, validate: { _ in trustCalls += 1; return identity })
            XCTAssertEqual(result?.bundleID, identity.bundleID)
        }
        XCTAssertEqual(trustCalls, 1, "Cache hits must not construct signing information")
        XCTAssertEqual(stampCalls, 2, "Only cold validation may perform before/after filesystem checks")
        let snapshot = cache.diagnosticSnapshot()
        XCTAssertEqual(snapshot["validationCalls"] as? UInt64, UInt64(trustCalls))
        XCTAssertEqual(snapshot["stampChecks"] as? UInt64, UInt64(stampCalls))
        XCTAssertEqual(snapshot["observedHelperImages"] as? Int, 1)
        XCTAssertEqual(snapshot["observedHelperKeys"] as? Int, 1)
        XCTAssertEqual((snapshot["cache"] as? [String: Any])?["hits"] as? UInt64, 59_999)
        let serialized = String(data: try! JSONSerialization.data(withJSONObject: snapshot), encoding: .utf8)!
        XCTAssertFalse(serialized.contains("Claude.app"))

        _ = cache.identity(helperHash: Data([2]), appPath: "/Applications/Claude.app", now: 1,
            stamp: { _ in "unchanged" }, validate: { _ in trustCalls += 1; return identity })
        // A change within the observation TTL deliberately waits for expiry.
        _ = cache.identity(helperHash: Data([1]), appPath: "/Applications/Claude.app", now: 1,
            stamp: { _ in XCTFail("Warm hit performed file I/O"); return "replaced" }, validate: { _ in trustCalls += 1; return identity })
        _ = cache.identity(helperHash: Data([1]), appPath: "/Applications/Claude.app", now: 61,
            stamp: { _ in "unchanged" }, validate: { _ in trustCalls += 1; return identity })
        XCTAssertEqual(trustCalls, 3)
        XCTAssertEqual(cache.diagnosticSnapshot()["validationCalls"] as? UInt64, 3)
        XCTAssertEqual(cache.diagnosticSnapshot()["observedHelperImages"] as? Int, 2)
    }

    func testHelperCacheRejectsChangedValidationAndCachesNegativeAnswers() {
        let cache = HelperContainingAppCache()
        var generation = "before"
        var calls = 0
        let identity = CredentialAccessPolicy.ValidatedIdentity(bundleID: "fixture", teamID: "TEAM",
            signingValidated: true, isApplePlatform: false)
        let changed = cache.identity(helperHash: Data([1]), appPath: "/app", now: 1,
            stamp: { _ in generation }, validate: { _ in generation = "after"; return identity })
        XCTAssertNil(changed)
        for _ in 0..<100 {
            XCTAssertNil(cache.identity(helperHash: Data([1]), appPath: "/app", now: 1,
                stamp: { _ in generation }, validate: { _ in calls += 1; return nil }))
        }
        XCTAssertEqual(calls, 1)
        XCTAssertNil(cache.identity(helperHash: Data(), appPath: "/app", now: 1,
            stamp: { _ in generation }, validate: { _ in XCTFail("Missing ES hash"); return identity }))
    }

    func testHelperDiagnosticDistinctTrackingIsBoundedAndReportsTruncation() {
        let cache = HelperContainingAppCache()
        for n in 0..<1_100 {
            _ = cache.identity(helperHash: Data(String(n).utf8), appPath: "/fixture/\(n).app", now: 1,
                stamp: { _ in "stable" }, validate: { _ in nil })
        }
        let snapshot = cache.diagnosticSnapshot()
        XCTAssertEqual(snapshot["observedHelperImages"] as? Int, 1_024)
        XCTAssertEqual(snapshot["observedHelperKeys"] as? Int, 1_024)
        XCTAssertEqual(snapshot["distinctTrackingTruncated"] as? Bool, true)
        XCTAssertEqual(snapshot["validationCalls"] as? UInt64, 1_100)
    }

    func testSixtyThousandRepeatedReadsAdmitOneClosureBeforeQueueing() {
        let gate = CredentialObservationGate()
        var admitted = 0
        for _ in 0..<60_000 {
            if case .admitted = gate.admit(key(), now: 1) { admitted += 1 }
        }
        XCTAssertEqual(admitted, 1)
        XCTAssertEqual(gate.snapshot()["coalescedBeforeQueue"] as? UInt64, 59_999)
        XCTAssertEqual(gate.snapshot()["pendingIncludingDelayedReview"] as? Int, 1)
    }
    func testQueueMetricsSeparateWaitingActiveAndDelayedReview() {
        let gate = CredentialObservationGate()
        guard case .admitted(let ticket) = gate.admit(key(), now: 1) else { return XCTFail() }
        XCTAssertEqual(gate.snapshot(now: 2)["queued"] as? Int, 1)
        XCTAssertEqual(gate.snapshot(now: 2)["oldestQueuedAgeMilliseconds"] as? Double, 1000)
        gate.began(ticket, now: 2)
        XCTAssertEqual(gate.snapshot(now: 2)["active"] as? Int, 1)
        XCTAssertEqual(gate.snapshot(now: 2)["queued"] as? Int, 0)
        gate.workEnded()
        XCTAssertEqual(gate.snapshot(now: 3)["delayedReview"] as? Int, 1)
        gate.finish(ticket)
        XCTAssertEqual(gate.snapshot(now: 3)["pendingIncludingDelayedReview"] as? Int, 0)
    }
    func testDifferentTargetOwnerFileAndProcessAreNotCoalesced() {
        let gate = CredentialObservationGate()
        for k in [key(), key(path: "/other/Cookies"), key(actor: 2), key(inode: 2), key(uid: 502)] {
            guard case .admitted = gate.admit(k, now: 1) else { return XCTFail("Distinct evidence suppressed") }
        }
    }
    func testPressureIsSeparateFromDuplicatesAndCapacityRecovers() {
        let gate = CredentialObservationGate(maximumPending: 1, maximumEntries: 2)
        guard case .admitted(let first) = gate.admit(key(), now: 1) else { return XCTFail() }
        guard case .coalesced = gate.admit(key(), now: 2) else { return XCTFail() }
        guard case .pressure(let report) = gate.admit(key(actor: 2), now: 3) else { return XCTFail() }
        XCTAssertTrue(report)
        gate.finish(first); gate.finish(first)
        guard case .admitted = gate.admit(key(actor: 2), now: 4) else { return XCTFail("Pressure poisoned a future retry") }
        XCTAssertEqual(gate.snapshot()["pressureDrops"] as? UInt64, 1)
        XCTAssertEqual(gate.snapshot()["peakPending"] as? Int, 1)
    }
    func testCompletedKeyWindowExpiresAndRecordStorageStaysBounded() {
        let gate = CredentialObservationGate(maximumPending: 1, maximumEntries: 2, window: 10)
        for n in 0..<100 {
            guard case .admitted(let ticket) = gate.admit(key(path: "/\(n)/Cookies"), now: Double(n)) else { return XCTFail() }
            gate.finish(ticket)
        }
        XCTAssertEqual(gate.snapshot()["retainedKeys"] as? Int, 2)
        guard case .admitted = gate.admit(key(path: "/99/Cookies"), now: 111) else { return XCTFail() }
    }
    func testCoalescedReadStillRefreshesExactKeychainCopyEvidence() {
        let gate = CredentialObservationGate()
        let tracker = KeychainTransferFallbackTracker()
        let process = Nick.ProcessInstanceIdentity(pid: 40, startSeconds: 10, startMicroseconds: 1, pidVersion: 2)
        let reused = Nick.ProcessInstanceIdentity(pid: 40, startSeconds: 11, startMicroseconds: 1, pidVersion: 3)
        let path = "/fixture/Library/Keychains/login.keychain-db"
        let t = Date(timeIntervalSince1970: 1000)
        tracker.recordRead(sourcePath: path, process: process, at: t)
        guard case .admitted = gate.admit(key(path: path), now: 1) else { return XCTFail() }
        tracker.recordRead(sourcePath: path, process: process, at: t.addingTimeInterval(29))
        guard case .coalesced = gate.admit(key(path: path), now: 30) else { return XCTFail() }
        XCTAssertEqual(tracker.pendingReadForExternalClose(destinationPath: "/fixture/copy.db", process: process, at: t.addingTimeInterval(50))?.sourcePath, path)
        XCTAssertNil(tracker.pendingReadForExternalClose(destinationPath: "/fixture/copy.db", process: reused, at: t.addingTimeInterval(50)))
    }
    func testStaleTimerCannotCancelLaterReadOrDifferentSource() throws {
        let tracker = KeychainTransferFallbackTracker()
        let process = Nick.ProcessInstanceIdentity(pid: 41, startSeconds: 10, startMicroseconds: 1)
        let t = Date(timeIntervalSince1970: 1000)
        let first = try XCTUnwrap(tracker.recordRead(sourcePath: "/a/Library/Keychains/one", process: process, at: t))
        let second = try XCTUnwrap(tracker.recordRead(sourcePath: "/b/Library/Keychains/two", process: process, at: t.addingTimeInterval(1)))
        XCTAssertFalse(tracker.cancelIfMatching(process: process, pending: first))
        tracker.cancel(process: process, sourcePath: first.sourcePath)
        XCTAssertTrue(tracker.hasPendingRead(process: process, matching: second))
    }
    func testPressureDoesNotPreventIndependentCorrelationRecording() {
        let gate = CredentialObservationGate(maximumPending: 1, maximumEntries: 1)
        _ = gate.admit(key(), now: 1)
        let tracker = KeychainTransferFallbackTracker()
        let p = Nick.ProcessInstanceIdentity(pid: 42, startSeconds: 1, startMicroseconds: 1)
        tracker.recordRead(sourcePath: "/fixture/Library/Keychains/store", process: p, at: Date(timeIntervalSince1970: 1000))
        guard case .pressure = gate.admit(key(actor: 2), now: 2) else { return XCTFail() }
        XCTAssertNotNil(tracker.pendingReadForExternalClose(destinationPath: "/fixture/copy", process: p, at: Date(timeIntervalSince1970: 1001)))
    }
    func testValidatedCacheSingleFlightNegativeResultExpiryAndIdentityChange() {
        let cache = BoundedAttributionCache<String, String>(capacity: 2, maximumInFlight: 1, ttl: 5)
        guard case .load = cache.lookupOrReserve("process-v1-hash-A", now: 0) else { return XCTFail() }
        guard case .busy = cache.lookupOrReserve("process-v1-hash-A", now: 0) else { return XCTFail() }
        cache.complete("process-v1-hash-A", value: nil, now: 1)
        guard case .hit(let value) = cache.lookupOrReserve("process-v1-hash-A", now: 2) else { return XCTFail() }
        XCTAssertNil(value)
        guard case .load = cache.lookupOrReserve("process-v2-hash-A", now: 2) else { return XCTFail("PID reuse must not hit prior identity") }
        cache.complete("process-v2-hash-A", value: "new", now: 2)
        guard case .load = cache.lookupOrReserve("process-v1-hash-A", now: 7) else { return XCTFail("Expired trust reused") }
    }
    func testChangedIdentityResultIsNeverCachedAndCacheCapacityIsHardBounded() {
        let cache = BoundedAttributionCache<Int, Int>(capacity: 2)
        for n in 0..<100 {
            guard case .load = cache.lookupOrReserve(n, now: 0) else { return XCTFail() }
            cache.complete(n, value: n, now: 0)
        }
        XCTAssertEqual(cache.snapshot()["entries"] as? Int, 2)
        guard case .load = cache.lookupOrReserve(101, now: 0) else { return XCTFail() }
        cache.complete(101, value: 101, cache: false, now: 0)
        guard case .load = cache.lookupOrReserve(101, now: 0) else { return XCTFail("Changed image result cached") }
    }
    func testRefreshDoesNotEvictItsOwnNewerGeneration() {
        let cache = BoundedAttributionCache<Int, Int>(capacity: 3, ttl: 5)
        for (key, now) in [(1, 0.0), (2, 2.0), (1, 5.0), (3, 6.0)] {
            guard case .load = cache.lookupOrReserve(key, now: now) else { return XCTFail() }
            cache.complete(key, value: key, now: now)
        }
        guard case .hit(let value) = cache.lookupOrReserve(1, now: 7) else { return XCTFail() }
        XCTAssertEqual(value, 1)
    }

    func testPositiveAttributionExpiresAtExactBoundaryAndRefreshes() {
        let cache = BoundedAttributionCache<String, String>(ttl: 5)
        guard case .load = cache.lookupOrReserve("image", now: 10) else { return XCTFail() }
        cache.complete("image", value: "validated", now: 11)
        guard case .hit(let value) = cache.lookupOrReserve("image", now: 15.999) else { return XCTFail() }
        XCTAssertEqual(value, "validated")
        guard case .load = cache.lookupOrReserve("image", now: 16) else {
            return XCTFail("An expired positive attribution must be revalidated")
        }
        cache.complete("image", value: nil, now: 16)
        guard case .hit(let value) = cache.lookupOrReserve("image", now: 17) else { return XCTFail() }
        XCTAssertNil(value, "A failed refresh must not recover the old positive result")
    }

    func testChangedImageCompletionReleasesReservationWithoutPublishingTrust() {
        let cache = BoundedAttributionCache<String, String>(maximumInFlight: 1)
        guard case .load = cache.lookupOrReserve("old-image", now: 1) else { return XCTFail() }
        cache.complete("old-image", value: "stale", cache: false, now: 2)
        XCTAssertEqual(cache.snapshot()["inFlight"] as? Int, 0)
        XCTAssertEqual(cache.snapshot()["entries"] as? Int, 0)
        guard case .load = cache.lookupOrReserve("new-image", now: 2) else { return XCTFail() }
        cache.complete("new-image", value: "fresh", now: 2)
        guard case .load = cache.lookupOrReserve("old-image", now: 3) else {
            return XCTFail("Discarded result became trusted")
        }
        cache.complete("old-image", value: nil, cache: false, now: 3)
    }

    func testBusyAttributionDoesNotPoisonRetryAfterCapacityReturns() {
        let cache = BoundedAttributionCache<String, String>(maximumInFlight: 1)
        guard case .load = cache.lookupOrReserve("first", now: 1) else { return XCTFail() }
        guard case .busy = cache.lookupOrReserve("second", now: 1) else { return XCTFail() }
        cache.complete("first", value: nil, now: 1)
        guard case .load = cache.lookupOrReserve("second", now: 2) else {
            return XCTFail("Busy must remain retryable, without a fabricated cached result")
        }
        cache.complete("second", value: "validated", now: 2)
        guard case .hit(let value) = cache.lookupOrReserve("second", now: 3) else { return XCTFail() }
        XCTAssertEqual(value, "validated")
    }

    func testConcurrentEquivalentAttributionMissesReserveExactlyOneValidation() {
        let cache = BoundedAttributionCache<String, String>()
        let counts = AttributionLookupCounts()
        DispatchQueue.concurrentPerform(iterations: 128) { _ in
            switch cache.lookupOrReserve("same-image", now: 1) {
            case .load: counts.record(load: true)
            case .busy: counts.record(load: false)
            case .hit: counts.recordUnexpectedHit()
            }
        }
        XCTAssertEqual(counts.loads, 1)
        XCTAssertEqual(counts.busy, 127)
        XCTAssertEqual(counts.hits, 0)
        XCTAssertEqual(cache.snapshot()["inFlight"] as? Int, 1)
        cache.complete("same-image", value: "validated", now: 2)
        guard case .hit(let value) = cache.lookupOrReserve("same-image", now: 3) else { return XCTFail() }
        XCTAssertEqual(value, "validated")
        XCTAssertEqual(cache.snapshot()["inFlight"] as? Int, 0)
    }

}

// Read after concurrentPerform has joined every worker.
private final class AttributionLookupCounts: @unchecked Sendable {
    private let lock = NSLock()
    private(set) var loads = 0
    private(set) var busy = 0
    private(set) var hits = 0
    func record(load: Bool) {
        lock.withLock { if load { loads += 1 } else { busy += 1 } }
    }
    func recordUnexpectedHit() { lock.withLock { hits += 1 } }
}
