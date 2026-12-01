import XCTest
@testable import Nick

final class RuntimeDiagnosticsTests: XCTestCase {
    func testActualResponseClaimHasExactlyOneWinnerUnderRace() {
        let reply = DeferredAuthReply(), lock = NSLock()
        var winners = 0
        DispatchQueue.concurrentPerform(iterations: 1000) { _ in
            if reply.submit(source: .worker, allow: false, body: { _, _ in .accepted }) != nil { lock.lock(); winners += 1; lock.unlock() }
        }
        XCTAssertEqual(winners, 1)
    }
    func testPendingSurvivesClaimAndAPIFailureUntilAcceptedReturn() throws {
        let d = PendingAuthDiagnostics(), key = PendingAuthDiagnostics.Key(address: 1, machTime: 100)
        d.received(key, event: 5, deadline: 200)
        d.phase(key, .credentialValidation); d.phase(key, .workerClaimed)
        XCTAssertEqual(d.snapshot(now: 140)["pending"] as? Int, 1)
        XCTAssertTrue(d.warnings(now: 149).isEmpty)
        d.responseStarted(key); d.responseReturned(key, accepted: false)
        let warning = try XCTUnwrap(d.warnings(now: 150).first)
        XCTAssertEqual(warning["phase"] as? String, "responseFailed")
        XCTAssertTrue(d.warnings(now: 190).isEmpty)
        d.responseStarted(key); d.responseReturned(key, accepted: true)
        XCTAssertEqual(d.snapshot(now: 200)["pending"] as? Int, 0)
        XCTAssertEqual(d.snapshot(now: 200)["duplicateAttemptsWhilePending"] as? UInt64, 1)
    }
    func testAllDeferredPhasesRemainVisibleAndWarningsAreBounded() {
        let d = PendingAuthDiagnostics()
        for (i, phase) in [PendingAuthDiagnostics.Phase.callback, .credentialValidation, .prelaunchHash, .workerClaimed, .watchdogClaimed, .responseAPI].enumerated() {
            let key = PendingAuthDiagnostics.Key(address: UInt64(i), machTime: 10)
            d.received(key, event: UInt32(i), deadline: 100); d.phase(key, phase)
        }
        XCTAssertEqual(d.warnings(now: 60, limit: 2).count, 2)
        XCTAssertEqual(d.warnings(now: 60).count, 4)
        XCTAssertEqual(d.snapshot(now: 60)["pending"] as? Int, 6)
        XCTAssertNoThrow(try JSONSerialization.data(withJSONObject: d.snapshot(now: 60)))
    }
    func testCapacityNeverEvictsUnansweredRequestAndAddressReuseIsDistinct() {
        let d = PendingAuthDiagnostics(capacity: 1)
        let first = PendingAuthDiagnostics.Key(address: 1, machTime: 10), next = PendingAuthDiagnostics.Key(address: 1, machTime: 11)
        d.received(first, event: 1, deadline: 20); d.received(next, event: 1, deadline: 20)
        XCTAssertEqual(d.snapshot(now: 12)["untrackedCapacityOverflows"] as? UInt64, 1)
        d.responseReturned(first, accepted: true); d.received(next, event: 1, deadline: 20)
        XCTAssertEqual(d.snapshot(now: 12)["pending"] as? Int, 1)
    }
    func testUSBProgressAndMemoryWorkRemainBounded() {
        let d = ScanWorkDiagnostics()
        for _ in 0..<100 { let id = d.usbStarted(); d.usbProgress(id, enumerated: 200_000, scanned: 0, finished: true) }
        XCTAssertEqual((d.snapshot()["usbRuns"] as? [[String: Any]])?.count, 32)
        d.scanStarted(); d.scanStarted(); d.hashed(bytes: 1024); d.scanEnded(); d.scanEnded()
        XCTAssertEqual(d.snapshot()["scansActive"] as? Int, 0)
        XCTAssertEqual(d.snapshot()["peakScansActive"] as? Int, 2)
        XCTAssertEqual(d.snapshot()["streamingHashBytes"] as? UInt64, 1024)
    }
    func testMountStartupRecordsPreserveUnknownPropertiesAndCorrelateUSBRun() throws {
        let d = USBMountDiagnostics(), id = try XCTUnwrap(d.received(path: "/Volumes/Synthetic-Test"))
        d.update(id, stage: "metadata-returned", fields: ["volumeIsLocal": true, "volumeIsRemovable": NSNull(), "volumeIsEjectable": true])
        d.update(id, stage: "scan-started", fields: ["usbRunID": UInt64(7)])
        d.update(id, stage: "scan-ended", finished: true, fields: ["endReason": "scanned-file-cap"])
        let record = try XCTUnwrap((d.snapshot()["mountRecords"] as? [[String: Any]])?.first)
        XCTAssertEqual(record["usbRunID"] as? UInt64, 7)
        XCTAssertTrue(record["volumeIsRemovable"] is NSNull)
        XCTAssertEqual(record["finished"] as? Bool, true)
        let json = try JSONSerialization.data(withJSONObject: d.snapshot())
        XCTAssertFalse(String(decoding: json, as: UTF8.self).contains("Synthetic-Test"))
    }
    func testMountTokensStableWithinSessionAndDifferentAcrossSessions() throws {
        let first = USBMountDiagnostics(), second = USBMountDiagnostics()
        _ = first.received(path: "/Volumes/Synthetic")
        _ = first.received(path: "/Volumes/Synthetic")
        _ = second.received(path: "/Volumes/Synthetic")
        let records = try XCTUnwrap(first.snapshot()["mountRecords"] as? [[String: Any]])
        let other = try XCTUnwrap((second.snapshot()["mountRecords"] as? [[String: Any]])?.first)
        XCTAssertEqual(records[0]["mountToken"] as? String, records[1]["mountToken"] as? String)
        XCTAssertNotEqual(records[0]["mountToken"] as? String, other["mountToken"] as? String)
    }
    func testMountDiagnosticsNeverEvictUnfinishedWorkAndCountOverflow() throws {
        let d = USBMountDiagnostics(capacity: 2)
        let first = try XCTUnwrap(d.received(path: "/Volumes/A"))
        _ = d.received(path: "/Volumes/B")
        XCTAssertNil(d.received(path: "/Volumes/C"))
        XCTAssertEqual(d.snapshot()["mountRecordOverflows"] as? UInt64, 1)
        d.update(first, stage: "rejected-metadata-error", finished: true,
                 fields: ["errorDomain": "NSCocoaErrorDomain", "errorCode": 260])
        XCTAssertNotNil(d.received(path: "/Volumes/D"))
        XCTAssertEqual((d.snapshot()["mountRecords"] as? [[String: Any]])?.count, 2)
        XCTAssertEqual(d.snapshot()["mountReceivedCount"] as? UInt64, 4)
    }
    func testMountReceiptVisibleBeforeEligibilityAndHistoryBounded() throws {
        let d = USBMountDiagnostics(), id = try XCTUnwrap(d.received(path: "/private/tmp/preparation"))
        var record = try XCTUnwrap((d.snapshot()["mountRecords"] as? [[String: Any]])?.first)
        XCTAssertEqual(record["stage"] as? String, "received")
        XCTAssertEqual(record["pathIsVolumesPrefix"] as? Bool, false)
        for _ in 0..<100 { d.update(id, stage: "metadata-requested") }
        record = try XCTUnwrap((d.snapshot()["mountRecords"] as? [[String: Any]])?.first)
        XCTAssertEqual((record["history"] as? [[String: Any]])?.count, 12)
        XCTAssertNoThrow(try JSONSerialization.data(withJSONObject: d.snapshot()))
    }
    private func report(namespace: String = "ENDPOINTSECURITY", code: Int = 2, bundle: String = "com.ehsanazish.nick.NickExtension") throws -> Data {
        let body: [String: Any] = ["incident": "B35E0200-3333-4444-8888-000000000001", "pid": 42,
            "procLaunch": "2026-11-19 10:00:00.000 +0000", "captureTime": "2026-11-19 10:10:00.000 +0000",
            "termination": ["namespace": namespace, "code": code], "bundleInfo": ["CFBundleIdentifier": bundle, "CFBundleVersion": "5110"]]
        return try JSONSerialization.data(withJSONObject: body)
    }
    func testIPSParsingAndStrictPreviousSessionCorrelation() throws {
        let body = try report(), twoObjects = Data("{\"bug_type\":\"309\"}\n".utf8) + body
        let match = try XCTUnwrap(EndpointTerminationReport.parse(twoObjects))
        var session: [String: Any] = ["processID": 42, "version": "5110", "processStartedAt": match.launch.timeIntervalSince1970 + 2, "updatedAt": match.captured.timeIntervalSince1970 - 25]
        XCTAssertTrue(EndpointTerminationReport.matchesPrevious(match, session: session))
        session["processStartedAt"] = match.launch.timeIntervalSince1970 + 1000
        XCTAssertFalse(EndpointTerminationReport.matchesPrevious(match, session: session))
        session["processStartedAt"] = match.launch.timeIntervalSince1970
        session["version"] = "5109"
        XCTAssertFalse(EndpointTerminationReport.matchesPrevious(match, session: session))
    }
    func testRejectsOtherTerminationsMalformedAndOversizeReports() throws {
        XCTAssertNil(EndpointTerminationReport.parse(try report(namespace: "SIGNAL")))
        XCTAssertNil(EndpointTerminationReport.parse(try report(code: 1)))
        XCTAssertNil(EndpointTerminationReport.parse(try report(bundle: "other.app")))
        XCTAssertNil(EndpointTerminationReport.parse(Data("not JSON".utf8)))
        XCTAssertNil(EndpointTerminationReport.parse(Data(repeating: 0, count: 8 * 1024 * 1024 + 1)))
    }
    func testTerminationCountsSeparateHistoryBuildAndExactProcess() throws {
        let old = try XCTUnwrap(EndpointTerminationReport.parse(try report()))
        let current: [String: Any] = ["version": "5120", "processID": 42,
            "processStartedAt": old.launch.timeIntervalSince1970 + 86_400]
        let previous: [String: Any] = ["version": old.build, "processID": old.pid,
            "processStartedAt": old.launch.timeIntervalSince1970,
            "updatedAt": old.captured.timeIntervalSince1970 - 25]
        let counts = EndpointTerminationReport.counts([old, old], current: current, previous: previous)
        XCTAssertEqual(counts, .init(historical: 1, currentBuild: 0, currentProcess: 0, previousSession: 1))
        let sameBuildOtherPID = EndpointTerminationReport.Match(incidentID: UUID().uuidString,
            pid: 99, launch: old.launch, captured: old.captured, build: "5120")
        let second = EndpointTerminationReport.counts([old, sameBuildOtherPID], current: current, previous: nil)
        XCTAssertEqual(second, .init(historical: 2, currentBuild: 1, currentProcess: 0, previousSession: 0))
        var matching = previous
        XCTAssertTrue(EndpointTerminationReport.matchesProcess(old, session: matching))
        matching["processStartedAt"] = old.launch.timeIntervalSince1970 + 1_000
        XCTAssertFalse(EndpointTerminationReport.matchesProcess(old, session: matching), "PID reuse is not a match")
    }

}

final class ExtensionHealthPublicationTests: XCTestCase {
    private func syntheticHealth() throws -> [String: Any] {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("Validation/fixtures/extension-health-synthetic.json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func testMeasuredShapeRoundTripsAllCountersHistoriesAndNulls() throws {
        let original = try syntheticHealth()
        let packed = try ExtensionHealthPublication.encode(original)
        let restored = try ExtensionHealthPublication.decode(packed)
        XCTAssertTrue(NSDictionary(dictionary: original).isEqual(to: restored))
        let xpc = try ExtensionHealthPublication.expandedJSON(packed)
        XCTAssertTrue(NSDictionary(dictionary: original).isEqual(to: try XCTUnwrap(JSONSerialization.jsonObject(with: xpc) as? [String: Any])))
        let disk = try XCTUnwrap(JSONSerialization.jsonObject(with: packed) as? [String: Any])
        XCTAssertEqual(disk["active"] as? Bool, original["active"] as? Bool)
        XCTAssertEqual(disk["updatedAt"] as? Double, original["updatedAt"] as? Double)
        XCTAssertEqual(disk["version"] as? String, original["version"] as? String)
        XCTAssertNotNil(disk["pendingAuthDiagnostics"])
        XCTAssertNotNil(disk["diskWriteBytesByWriter"])
    }

    func testLegacySmallRecordAndUnsignedCountersRemainReadable() throws {
        let health: [String: Any] = ["active": true, "version": "5999", "updatedAt": 1_800_000_000.5,
                                   "fault": NSNull(), "counter": UInt64.max]
        let legacy = try JSONSerialization.data(withJSONObject: health, options: [.sortedKeys])
        XCTAssertTrue(NSDictionary(dictionary: health).isEqual(to: try ExtensionHealthPublication.decode(legacy)))
        XCTAssertEqual(try ExtensionHealthPublication.encode(health), legacy)
    }

    func testCorruptUnsupportedOversizedAndMismatchedEnvelopeFails() throws {
        let packed = try ExtensionHealthPublication.encode(syntheticHealth())
        let envelope = try XCTUnwrap(JSONSerialization.jsonObject(with: packed) as? [String: Any])
        XCTAssertEqual(envelope["_nickHealthFormat"] as? String, "zlib-json-v1")
        for (key, value) in [("_nickHealthFormat", "unsupported" as Any),
                             ("_nickHealthPayload", "not-base64" as Any),
                             ("_nickHealthExpandedBytes", ExtensionHealthPublication.maximumExpandedBytes + 1 as Any),
                             ("_nickHealthExpandedBytes", 1 as Any),
                             ("active", !(envelope["active"] as? Bool ?? false) as Any)] {
            var bad = envelope; bad[key] = value
            XCTAssertThrowsError(try ExtensionHealthPublication.decode(JSONSerialization.data(withJSONObject: bad)))
        }
        XCTAssertThrowsError(try ExtensionHealthPublication.decode(Data(packed.prefix(packed.count / 2))))
        XCTAssertThrowsError(try ExtensionHealthPublication.decode(Data(repeating: 32, count: ExtensionHealthPublication.maximumStoredBytes + 1)))
        XCTAssertThrowsError(try ExtensionHealthPublication.encode(["_nickHealthFormat": "collision"]))
    }

    func testObservedShapeHealthWriteProjectionFallsBelowThirtyMiB() throws {
        let health = try syntheticHealth()
        let raw = try JSONSerialization.data(withJSONObject: health, options: [.sortedKeys])
        let packed = try ExtensionHealthPublication.encode(health)
        XCTAssertGreaterThan(raw.count, 20 * 1_024)
        XCTAssertLessThan(packed.count, raw.count * 2 / 3)
        let daily: (Int) -> UInt64 = { bytes in
            ExtensionDiskWriteBudget.projectedDailyBytes(healthRecordBytes: bytes, heartbeatInterval: 30,
                incidentSnapshotBytes: 0, incidentWritesPerDay: 0, endpointJournalBytesPerDay: 0,
                endpointCompactionBytesPerDay: 0)
        }
        XCTAssertGreaterThan(daily(raw.count), ExtensionDiskWriteBudget.dailyTargetBytes)
        XCTAssertLessThan(daily(packed.count), 30 * 1_024 * 1_024)
        print("Health publication synthetic shape: raw=\(raw.count), stored=\(packed.count), health-only bytes/day=\(daily(packed.count)); total budget remains independently measured")
    }

    func testFourPublicationFilesPreserveFreshnessAndActualSerializedByteAccounting() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent("NickHealth169-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        let file = folder.appendingPathComponent("health.json")
        var health = try syntheticHealth(), written = 0, rawWritten = 0
        for tick in 0..<4 {
            health["updatedAt"] = 1_800_000_000.0 + Double(tick * 30)
            let bytes = try ExtensionHealthPublication.encode(health)
            try bytes.write(to: file, options: .atomic)
            written += bytes.count
            rawWritten += try JSONSerialization.data(withJSONObject: health, options: [.sortedKeys]).count
            XCTAssertEqual(try FileManager.default.attributesOfItem(atPath: file.path)[.size] as? Int, bytes.count)
            let restored = try ExtensionHealthPublication.decode(Data(contentsOf: file))
            XCTAssertEqual(restored["updatedAt"] as? Double, health["updatedAt"] as? Double)
            XCTAssertTrue(NSDictionary(dictionary: health).isEqual(to: restored))
        }
        XCTAssertLessThan(written, rawWritten * 2 / 3)
        print("Four actual disposable health writes: \(written) serialized bytes versus \(rawWritten) legacy bytes; virtual 30-second ticks, no sleep or installed-workload claim")
    }

    func testRawFileDiagnosticReaderExpandsSameSnapshot() throws {
        let health = try syntheticHealth()
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("NickHealthReader169-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: file) }
        try ExtensionHealthPublication.encode(health).write(to: file)
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        let task = Process(), output = Pipe()
        task.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        task.arguments = ["-B", root.appendingPathComponent("Scripts/diagnostics/read-extension-health.py").path, file.path]
        task.standardOutput = output
        try task.run()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        task.waitUntilExit()
        XCTAssertEqual(task.terminationStatus, 0)
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertTrue(NSDictionary(dictionary: health).isEqual(to: result))

        let outside = FileManager.default.temporaryDirectory.appendingPathComponent("NickHealthOutside169-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: outside) }
        let outsideFile = outside.appendingPathComponent(file.lastPathComponent)
        try ExtensionHealthPublication.encode(health).write(to: outsideFile)
        let link = FileManager.default.temporaryDirectory.appendingPathComponent("NickHealthReader169-\(UUID().uuidString).json")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: outsideFile)
        defer { try? FileManager.default.removeItem(at: link) }
        for refused in [outsideFile.path, link.path, "/etc/passwd", "../extension_health.json"] {
            let denied = Process(), stdout = Pipe(), stderr = Pipe()
            denied.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
            denied.arguments = ["-B", root.appendingPathComponent("Scripts/diagnostics/read-extension-health.py").path, refused]
            denied.standardOutput = stdout; denied.standardError = stderr
            try denied.run()
            let outputBytes = stdout.fileHandleForReading.readDataToEndOfFile()
            denied.waitUntilExit()
            XCTAssertNotEqual(denied.terminationStatus, 0)
            XCTAssertTrue(outputBytes.isEmpty, "Refused paths must not disclose file contents")
        }
    }

}
