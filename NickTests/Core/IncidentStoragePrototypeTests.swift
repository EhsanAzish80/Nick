import XCTest
@testable import Nick

final class IncidentStoragePrototypeTests: XCTestCase {
    func testDisposableFormatsPreserveNativeSnapshotsAcrossUpdatesRemovalsClearAndRestore() throws {
        let original = IncidentStoreReferenceFixture.snapshot()
        var changed = original
        changed.incidents[0].lastNotifiedAt = IncidentStoreReferenceFixture.date(10)
        changed.incidents[0].actions[0].recordOccurrence(at: IncidentStoreReferenceFixture.date(20))
        changed.evictedIncidentCount += 1
        var removed = changed
        removed.incidents.remove(at: 2)
        removed.dismissalTombstones = []
        removed.expectedCooldowns = ["new.fixture.cooldown": 123]
        removed.learnedReviewEntries[0].confirmedIncidentIDs.insert(IncidentStoreReferenceFixture.id(900))
        removed.networkIngestCursor?.deliveredEventIDs.remove(IncidentStoreReferenceFixture.id(500))
        removed.networkIngestCursor?.deliveredEventIDs.insert(IncidentStoreReferenceFixture.id(901))
        let cleared = IncidentStoreSnapshot(incidents: [], dismissalTombstones: [], expectedCooldowns: [:])
        let expected = [original, changed, removed, cleared, original]
        let input = try JSONSerialization.data(withJSONObject: [
            "schema": 1, "syntheticFixtureOnly": true,
            "snapshots": try expected.map { try JSONSerialization.jsonObject(with: IncidentStoreReferenceFixture.encode($0)) }
        ], options: [.sortedKeys])
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = ["-IB", root.appendingPathComponent("Scripts/diagnostics/incident-storage-probe.py").path, "--roundtrip"]
        let stdin = Pipe(), stdout = Pipe(), stderr = Pipe()
        process.standardInput = stdin
        process.standardOutput = stdout
        process.standardError = stderr
        try process.run()
        let timeout = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 60, execute: timeout)
        defer { timeout.cancel(); if process.isRunning { process.terminate() } }
        try stdin.fileHandleForWriting.write(contentsOf: input)
        try stdin.fileHandleForWriting.close()
        // Drain output before waitUntilExit: full native snapshots exceed pipe capacity.
        let data = stdout.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        let errors = stderr.fileHandleForReading.readDataToEndOfFile()
        XCTAssertEqual(process.terminationStatus, 0, String(decoding: errors, as: UTF8.self))
        let result = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(result["publication_authorized"] as? Bool, false)
        let rows = try XCTUnwrap(result["results"] as? [[String: Any]])
        XCTAssertEqual(rows.count, 3)
        XCTAssertEqual(Set(rows.compactMap { $0["backend"] as? String }), ["snapshot", "delta-journal", "sqlite"])
        for row in rows {
            let states = try XCTUnwrap(row["states"] as? [Any])
            XCTAssertEqual(states.count, expected.count)
            for (index, pair) in zip(states, expected).enumerated() {
                let (state, reference) = pair
                let restored = try JSONDecoder().decode(IncidentStoreSnapshot.self,
                    from: JSONSerialization.data(withJSONObject: state))
                XCTAssertEqual(restored, reference, "Native snapshot differs for \(row["backend"] ?? "unknown") at \(index)")
            }
        }
        XCTContext.runActivity(named: "Synthetic storage prototype inputs and observations") { activity in
            for (name, bytes) in [("storage-prototype-input.json", input), ("storage-prototype-output.json", data)] {
                let attachment = XCTAttachment(data: bytes, uniformTypeIdentifier: "public.json")
                attachment.name = name
                attachment.lifetime = .keepAlways
                activity.add(attachment)
            }
        }
    }
}
