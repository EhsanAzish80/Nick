import XCTest
import UserNotifications
@testable import Nick

final class IncidentStorePersistenceTests: XCTestCase {
    @MainActor
    func testRecoveredLegacyTargetIsTransientAndResolutionPreservesOriginalEvidence() throws {
        let store = try privilegedStore(now: { Date(timeIntervalSince1970: 200) })
        let time = Date(timeIntervalSinceReferenceDate: 819006623.173175)
        let signal = ThreatSignal(source: .filesystem, severity: .critical, timestamp: time,
            title: "YARA:fixture", description: "Original failed quarantine",
            context: ThreatSignalContext(fileInfo: FileInfo(path: "/synthetic/archive", sha256Hash: nil,
                entropy: nil, signingStatus: nil, sizeBytes: nil), metadata: ["reason": "endpoint_remediation",
                "ruleTier": "protected", "remediationStatus": "quarantine-failed"]))
        let alert = ThreatAlert(score: 0.98, content: .init(title: signal.title, description: signal.description,
            severity: .critical, recommendedAction: "Review"), contributingSignals: [signal], timestamp: time)
        _ = store.ingest([alert])
        let original = try XCTUnwrap(store.incidents.first)
        let hash = String(repeating: "a", count: 64)
        func receipt(path: String = "/synthetic/archive", digest: String? = nil) -> LegacyReassessmentReceipt {
            .init(path: path, threatName: signal.title, remediationTimestamp: time, sha256: digest ?? hash,
                  remediationFindingID: UUID(), detectionFindingID: UUID(), sourceEventID: UUID())
        }
        XCTAssertNil(store.reassessmentTarget(for: original.alert))
        XCTAssertFalse(store.acceptRecoveredReassessment(receipt(path: "/synthetic/other"), for: original.alert))
        XCTAssertFalse(store.acceptRecoveredReassessment(receipt(digest: "invalid"), for: original.alert))
        let recovered = receipt()
        XCTAssertTrue(store.acceptRecoveredReassessment(recovered, for: original.alert))
        XCTAssertEqual(store.incidents.first, original, "Recovery alone must not change incident history")
        XCTAssertEqual(store.reassessmentTarget(for: original.alert)?.sha256, hash)
        store.recordVerifiedReassessment(alertID: original.alert.id, expectedHash: String(repeating: "b", count: 64))
        XCTAssertEqual(store.incidents.first, original)
        store.recordVerifiedReassessment(alertID: original.alert.id, expectedHash: hash)
        let resolved = try XCTUnwrap(store.incidents.first)
        XCTAssertEqual(resolved.alert, original.alert)
        XCTAssertEqual(resolved.evidence, original.evidence)
        XCTAssertEqual(resolved.state, .resolved)
        XCTAssertTrue(resolved.actions.last?.detail?.contains(recovered.sourceEventID.uuidString) == true)
    }


    @MainActor
    func testVerifiedReassessmentPreservesFailureHistoryAndRequiresMatchingDigest() throws {
        let store = try privilegedStore(now: { Date(timeIntervalSince1970: 200) })
        let hash = String(repeating: "a", count: 64)
        func alert(reason: String, digest: String?, time: TimeInterval = 100) -> ThreatAlert {
            var metadata = ["reason": reason, "ruleTier": "protected"]
            if reason == "endpoint_remediation" { metadata["remediationStatus"] = "quarantine-failed" }
            let signal = ThreatSignal(source: .filesystem, severity: .critical,
                timestamp: Date(timeIntervalSince1970: time), title: "YARA:fixture", description: "Original evidence",
                context: ThreatSignalContext(fileInfo: FileInfo(path: "/synthetic/archive", sha256Hash: digest, entropy: nil, signingStatus: nil, sizeBytes: nil), metadata: metadata))
            return ThreatAlert(score: 0.98, content: .init(title: signal.title, description: signal.description,
                severity: .critical, recommendedAction: "Review"), contributingSignals: [signal], timestamp: signal.timestamp)
        }
        let detection = alert(reason: "endpoint_threat", digest: hash)
        let remediation = alert(reason: "endpoint_remediation", digest: nil)
        _ = store.ingest([detection, remediation])
        let failure = try XCTUnwrap(store.incidents.first { $0.alert.contributingSignals.first?.metadata["reason"] == "endpoint_remediation" })
        XCTAssertEqual(failure.displayStatus, .remediationNeeded)
        XCTAssertEqual(store.reassessmentTarget(for: failure.alert)?.sha256, hash)
        XCTAssertNil(store.reassessmentTarget(for: alert(reason: "endpoint_remediation", digest: nil, time: 101)))
        store.recordVerifiedReassessment(alertID: failure.alert.id, expectedHash: String(repeating: "b", count: 64))
        XCTAssertEqual(store.incidents.first { $0.id == failure.id }?.displayStatus, .remediationNeeded)
        store.recordVerifiedReassessment(alertID: failure.alert.id, expectedHash: hash)
        let resolved = try XCTUnwrap(store.incidents.first { $0.id == failure.id })
        XCTAssertEqual(resolved.displayStatus, .resolved)
        XCTAssertFalse(resolved.requiresAttention)
        let copy = SimpleAlertCopy.make(alert: resolved.alert, user: UserFacingAlertBuilder.shared.build(from: resolved.alert),
            isQuarantined: false, fileStillPresent: true, incident: resolved)
        XCTAssertEqual(copy.tone, .safe)
        XCTAssertEqual(copy.status, .resolved)
        XCTAssertTrue(copy.whatNickDid.contains("not moved or deleted"))
        XCTAssertFalse(copy.whatToDo.lowercased().contains("retry"))
        XCTAssertEqual(resolved.alert, failure.alert, "Original JSON evidence is retained")
        XCTAssertEqual(resolved.evidence, failure.evidence)
        XCTAssertTrue(resolved.isVisible)
        XCTAssertEqual(store.incidents.first { $0.alert.id == detection.id }?.displayStatus, .needsReview)
    }

    @MainActor
    func testUrgentFirstFindingSurvivesOlderSnapshotConfirmationButNotificationRetriesBatch() throws {
        let store = try privilegedStore()
        let first = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(first.outcomes, [.persisted(1)])
        XCTAssertEqual(store.ingest([try tamperAlert(operation: .unlink)]).outcomes, [.persisted(2)])
        store.confirmDurablePersistence(generation: 1)
        XCTAssertEqual(store.ingest([try tamperAlert(operation: .unlink)]).outcomes, [.persisted(3)])
        store.confirmDurablePersistence(generation: 3)
        let recurrence = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertFalse(recurrence.newlyActionable.isEmpty, "A notification can remain eligible without inventing new incident state")
        XCTAssertEqual(recurrence.outcomes, [.coalesced(4)])
    }

    func test_scorecardRecorderReadsProductionEncodedIncidentStore() throws {
        let signal = ThreatSignal(
            source: .persistence,
            severity: .high,
            timestamp: Date(timeIntervalSince1970: 100),
            title: "Launch daemon added",
            description: "Fixture",
            context: ThreatSignalContext(metadata: [
                "reason": "background-item-added",
                "rule": "persist_new_launchdaemon",
                "ruleTier": "protected",
                "signalSeverity": "high"
            ])
        )
        let tccSignal = ThreatSignal(
            source: .endpointSecurity,
            severity: .medium,
            timestamp: Date(timeIntervalSince1970: 101),
            title: "Automation permission granted",
            description: "Fixture",
            context: ThreatSignalContext(metadata: [
                "appleEvent": "tcc-permission-modified",
                "ruleTier": "review",
                "signalSeverity": "medium"
            ])
        )
        let alert = ThreatAlert(
            score: 0.9,
            content: .init(
                title: "Launch daemon added", description: "Fixture",
                severity: .high, recommendedAction: "Review"
            ),
            contributingSignals: [signal, tccSignal],
            timestamp: Date(timeIntervalSince1970: 100),
            occurrenceCount: 3
        )
        let incident = SecurityIncident(
            id: UUID(uuidString: "11111111-1111-1111-1111-111111111111")!,
            key: "fixture", alert: alert, evidence: [Evidence(signal: signal)], state: .reviewed
        )
        let snapshot = IncidentStoreSnapshot(
            incidents: [incident], dismissalTombstones: [], expectedCooldowns: [:]
        )
        let record = PrivilegedIncidentStoreRecord(
            revision: 7, payload: try JSONEncoder().encode(snapshot)
        )
        let encodedRecord = try JSONEncoder().encode(record)

        let repository = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let process = Process()
        let output = Pipe()
        let input = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/python3")
        process.arguments = [
            repository.appendingPathComponent("Scripts/validate-installed-scorecard.py").path,
            "--inspect-store"
        ]
        process.standardInput = input
        process.standardOutput = output
        process.standardError = output
        try process.run()
        input.fileHandleForWriting.write(encodedRecord)
        try input.fileHandleForWriting.close()
        process.waitUntilExit()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        XCTAssertEqual(process.terminationStatus, 0, String(decoding: data, as: UTF8.self))
        let decoded = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let fingerprint = try XCTUnwrap(decoded.values.first as? [String: Any])
        XCTAssertEqual(
            fingerprint["reasons"] as? [String],
            ["background-item-added", "persist_new_launchdaemon", "tcc-permission-modified"]
        )
        XCTAssertEqual(fingerprint["tiers"] as? [String], ["protected", "review"])
        XCTAssertEqual(fingerprint["signalSeverities"] as? [String], ["high", "medium"])
        XCTAssertTrue(try XCTUnwrap(decoded.keys.first).hasSuffix(":3:reviewed"))
    }

    @MainActor
    func test_networkIngestCursorPersistsAndRestoresWithoutReplayingHistory() throws {
        let oldID = UUID()
        let newID = UUID()
        let snapshot = IncidentStoreSnapshot(
            incidents: [],
            dismissalTombstones: [],
            expectedCooldowns: [:],
            networkIngestCursor: NetworkIngestCursor(
                initializedAt: Date(timeIntervalSince1970: 100),
                deliveredEventIDs: [oldID]
            )
        )
        var persistedPayload: Data?
        let store = IncidentStore(persistOnInit: false)
        try store.installPrivilegedSnapshot(try JSONEncoder().encode(snapshot)) { payload, _ in
            persistedPayload = payload
        }

        let finding = NetworkFinding(event: NetworkBlockEvent(
            id: newID,
            timestamp: Date(timeIntervalSince1970: 200),
            host: "review.example",
            appIdentifier: "com.example.browser",
            decision: .observed,
            reason: NetworkObservationReason.knownThreat.rawValue,
            reasonTitle: NetworkObservationReason.knownThreat.userTitle
        ))
        let alert = ThreatAlert(
            id: finding.signal.id,
            score: finding.score,
            content: AlertContent(
                title: finding.signal.title,
                description: finding.signal.description,
                severity: finding.signal.severity,
                recommendedAction: finding.recommendedAction
            ),
            contributingSignals: [finding.signal],
            timestamp: finding.signal.timestamp
        )
        _ = store.ingest([alert])

        let persisted = try XCTUnwrap(persistedPayload)
        let decoded = try JSONDecoder().decode(IncidentStoreSnapshot.self, from: persisted)
        XCTAssertEqual(decoded.networkIngestCursor?.deliveredEventIDs, [oldID, newID])

        let restored = IncidentStore(persistOnInit: false)
        try restored.installPrivilegedSnapshot(persisted) { _, _ in
            // Restoring this fixture must not write another privileged snapshot.
        }
        XCTAssertEqual(restored.networkIngestCursor?.deliveredEventIDs, [oldID, newID])
    }

    @MainActor
    func test_manualEROFSQuarantineFailurePersistsNeedsActionWithoutNotification() throws {
        let store = try privilegedStore()
        let alert = Self.malwareAlert()
        let ingest = store.ingest([alert])
        let queue = DurableIncidentNotificationQueue()
        queue.stage(ingest.newlyActionable, for: try XCTUnwrap(ingest.outcomes.first?.generation))
        _ = queue.confirm(generation: store.lastQueuedGeneration)

        let failure = QuarantineFailure(
            reason: .readOnlyVolume,
            errorDomain: NSPOSIXErrorDomain,
            errorCode: Int(EROFS),
            volumeName: "NickReadOnly"
        )
        store.recordQuarantineFailure(alertID: alert.id, failure: failure)

        let incident = try XCTUnwrap(store.incidents.first)
        XCTAssertEqual(incident.state, .new)
        XCTAssertTrue(incident.isVisible)
        XCTAssertEqual(incident.alert.title, "EICAR Anti-Malware Test File")
        XCTAssertEqual(incident.alert.recommendedAction, failure.guidance)
        XCTAssertEqual(incident.actions.last?.action, .quarantineFailed)
        XCTAssertTrue(incident.actions.last?.detail?.contains("NSPOSIXErrorDomain:30") == true)
        XCTAssertTrue(queue.confirm(generation: store.lastQueuedGeneration).isEmpty)

        let payload = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: store.incidents, dismissalTombstones: [], expectedCooldowns: [:]
        ))
        let restored = IncidentStore(persistOnInit: false)
        try restored.installPrivilegedSnapshot(payload) { _, _ in
            // Persistence is deliberately inert while verifying snapshot restoration.
        }
        XCTAssertEqual(restored.incidents.first?.actions.last?.action, .quarantineFailed)
        XCTAssertEqual(restored.incidents.first?.alert.recommendedAction, failure.guidance)
    }

    @MainActor
    func test_quarantineENOENTResolvesWithNote() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = Self.malwareAlert()
        _ = store.ingest([alert])
        store.recordQuarantineFailure(
            alertID: alert.id,
            failure: QuarantineFailure(reason: .fileGone, errorDomain: NSPOSIXErrorDomain, errorCode: Int(ENOENT))
        )
        XCTAssertEqual(store.incidents.first?.state, .resolved)
        XCTAssertEqual(store.incidents.first?.actions.last?.action, .quarantineFailed)
    }

    @MainActor
    func test_quarantineRetrySuccessClearsFailureAndRecordsSuccess() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = Self.malwareAlert()
        _ = store.ingest([alert])
        store.recordQuarantineFailure(
            alertID: alert.id,
            failure: QuarantineFailure(reason: .readOnlyVolume, errorDomain: NSPOSIXErrorDomain, errorCode: Int(EROFS))
        )
        store.recordQuarantineSuccess(alertID: alert.id)
        XCTAssertEqual(store.incidents.first?.state, .resolved)
        XCTAssertEqual(store.incidents.first?.actions.last?.action, .quarantined)
        XCTAssertNil(store.incidents.first?.alert.contributingSignals.first?.metadata["remediationStatus"])
    }

    @MainActor
    func test_quarantineFailureSimpleAdvancedParity() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = Self.malwareAlert()
        _ = store.ingest([alert])
        store.recordQuarantineFailure(
            alertID: alert.id,
            failure: QuarantineFailure(reason: .readOnlyVolume, errorDomain: NSPOSIXErrorDomain, errorCode: Int(EROFS))
        )
        let advancedIDs = Set(store.visibleAlerts.map(\.id))
        let simpleIDs = Set(store.visibleAlerts.filter(\.isUserVisibleFinding).map(\.id))
        XCTAssertEqual(simpleIDs, advancedIDs)
    }

    @MainActor
    func test_duplicateEventWithUnconfirmedStateQueuesNewGeneration() throws {
        let store = IncidentStore(persistOnInit: false)
        var writes: [UInt64] = []
        let snapshot = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: [], dismissalTombstones: [], expectedCooldowns: [:]
        ))
        try store.installPrivilegedSnapshot(snapshot) { _, generation in
            writes.append(generation)
        }
        let alert = try tamperAlert(operation: .unlink)

        let first = store.ingest([alert])
        XCTAssertEqual(first.outcomes, [.persisted(1)])
        XCTAssertEqual(writes, [1])
        XCTAssertTrue(store.hasUnconfirmedChanges)

        let replay = store.ingest([alert])
        XCTAssertEqual(replay.outcomes, [.persisted(2)], "Unconfirmed actionable evidence must be urgent")
        XCTAssertEqual(writes, [1, 2])
        XCTAssertTrue(store.hasUnconfirmedChanges)

        store.confirmDurablePersistence(generation: 2)
        XCTAssertFalse(store.hasUnconfirmedChanges)
        XCTAssertEqual(store.ingest([alert]).outcomes, [.suppressedByPolicy("duplicate event identifier")])
    }

    @MainActor
    func test_dismissedProtectedTamperReopensOnNewOccurrence() throws {
        var clock = Date(timeIntervalSince1970: 10_000)
        let store = IncidentStore(persistOnInit: false, now: { clock })
        let first = try tamperAlert(operation: .unlink)
        _ = store.ingest([first])
        store.performAuthenticatedUserAction(.dismissed, alertID: first.id)

        clock = clock.addingTimeInterval(60)
        let result = store.ingest([try tamperAlert(operation: .unlink)])

        XCTAssertEqual(result.outcomes, [.persisted(3)])
        XCTAssertEqual(result.newlyActionable.count, 1)
        XCTAssertEqual(store.incidents.first?.state, .new)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
        XCTAssertEqual(store.incidents.first?.previouslyDismissedAt, Date(timeIntervalSince1970: 10_000))
    }

    @MainActor
    func test_reviewTierDismissalRemainsSuppressedByPolicy() throws {
        let store = IncidentStore(persistOnInit: false)
        let signal = ThreatSignal(
            source: .process,
            severity: .info,
            title: "Review activity",
            description: "Review only",
            context: ThreatSignalContext(metadata: [
                "class": "audit", "reason": "endpoint_management_observed",
                "rule": "endpoint_management_observed", "ruleTier": "review",
            ])
        )
        let alert = ThreatAlert(
            score: 0.4,
            content: AlertContent(title: signal.title, description: signal.description, severity: .info, recommendedAction: "Review"),
            contributingSignals: [signal], timestamp: signal.timestamp
        )
        _ = store.ingest([alert])
        store.performAuthenticatedUserAction(.dismissed, alertID: alert.id)
        XCTAssertEqual(store.ingest([alert]).outcomes, [.suppressedByPolicy("dismissal")])
    }

    @MainActor
    func test_resolvedProtectedIncidentReopensVisibleAndNotifiesOnce() throws {
        for action in [IncidentActionKind.resolved] {
            var clock = Date(timeIntervalSince1970: 20_000)
            let store = IncidentStore(persistOnInit: false, now: { clock })
            let first = try tamperAlert(operation: .unlink)
            _ = store.ingest([first])
            store.performAuthenticatedUserAction(action, alertID: first.id)

            clock.addTimeInterval(60)
            let result = store.ingest([try tamperAlert(operation: .unlink)])

            XCTAssertEqual(result.newlyActionable.count, 1, "action=\(action)")
            XCTAssertEqual(store.incidents.first?.state, .new)
            XCTAssertEqual(store.incidents.first?.isVisible, true)
            XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
            XCTAssertEqual(store.incidents.first?.actions.last?.action, .reopened)
            XCTAssertEqual(
                store.incidents.first?.reopenedAfterState,
                action == .resolved ? .resolved : (action == .hidden ? .hidden : .reviewed)
            )
        }
    }

    @MainActor
    func test_identicalReviewedProtectedRecurrenceKeepsReviewVerdict() throws {
        for action in [IncidentActionKind.reviewed, .hidden] {
            var clock = Date(timeIntervalSince1970: 25_000)
            let store = IncidentStore(persistOnInit: false, now: { clock })
            let first = try tamperAlert(operation: .unlink)
            _ = store.ingest([first])
            store.performAuthenticatedUserAction(action, alertID: first.id)

            clock.addTimeInterval(900)
            let result = store.ingest([try tamperAlert(operation: .unlink)])

            XCTAssertTrue(result.newlyActionable.isEmpty, "action=\(action)")
            XCTAssertEqual(store.incidents.first?.state, .reviewed)
            XCTAssertEqual(store.incidents.first?.isVisible, action != .hidden)
            XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
            XCTAssertEqual(store.incidents.first?.actions.last?.action, action)
            XCTAssertNil(store.incidents.first?.reopenedAfterState)
        }
    }

    @MainActor
    func test_dismissalTombstonesAreBounded() throws {
        let store = IncidentStore(persistOnInit: false)
        for index in 0...IncidentStore.maximumDismissalTombstones {
            let finding = try XCTUnwrap(ExtensionFinding(event: Self.tamperEvent(
                operation: .unlink,
                target: "/Applications/Nick.app/tombstone-\(index)"
            )))
            let alert = ThreatAlert(
                score: finding.score,
                content: AlertContent(
                    title: finding.signal.title,
                    description: finding.signal.description,
                    severity: finding.signal.severity,
                    recommendedAction: finding.recommendedAction
                ),
                contributingSignals: [finding.signal],
                timestamp: finding.signal.timestamp
            )
            _ = store.ingest([alert])
            store.performAuthenticatedUserAction(.dismissed, alertID: alert.id)
        }

        XCTAssertEqual(
            store.dismissedAlertDeduplicationKeys.count,
            IncidentStore.maximumDismissalTombstones
        )
    }

    @MainActor
    func test_newProtectedRepeatWithinTenMinutesIncrementsWithoutSecondNotification() throws {
        var clock = Date(timeIntervalSince1970: 30_000)
        let store = IncidentStore(persistOnInit: false, now: { clock })
        let first = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(first.newlyActionable.count, 1)
        _ = store.markNotificationDelivered(
            alertID: try XCTUnwrap(first.newlyActionable.first?.id), at: clock
        )

        clock.addTimeInterval(599)
        let repeatResult = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(repeatResult.newlyActionable.count, 0)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
    }

    @MainActor
    func test_notificationBatchPersistsAllDeliveryTimesInOneGeneration() throws {
        var persisted: [(Data, UInt64)] = []
        let store = IncidentStore(persistOnInit: false)
        let emptySnapshot = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: [], dismissalTombstones: [], expectedCooldowns: [:]
        ))
        try store.installPrivilegedSnapshot(emptySnapshot) { payload, generation in
            persisted.append((payload, generation))
        }
        let first = try tamperAlert(operation: .unlink)
        let second = try tamperAlert(operation: .truncate)
        _ = store.ingest([first, second])
        persisted.removeAll()

        let timestamp = Date(timeIntervalSince1970: 55_000)
        let generation = store.markNotificationsDelivered(
            alertIDs: [first.id, second.id], at: timestamp
        )

        XCTAssertNotNil(generation)
        XCTAssertEqual(persisted.count, 1)
        XCTAssertEqual(store.incidents.map(\.lastNotifiedAt), [timestamp, timestamp])
    }

    @MainActor
    func test_newProtectedRepeatAfterTenMinutesNotifiesWithSameIncidentIdentifier() throws {
        var clock = Date(timeIntervalSince1970: 40_000)
        let store = IncidentStore(persistOnInit: false, now: { clock })
        let first = try tamperAlert(operation: .unlink)
        _ = store.ingest([first])
        _ = store.markNotificationDelivered(alertID: first.id, at: clock)
        let incidentID = try XCTUnwrap(store.incidents.first?.alert.id)

        clock.addTimeInterval(600)
        let repeatResult = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(repeatResult.newlyActionable.map(\.id), [incidentID])
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
    }

    @MainActor
    func test_persistedEventRedeliveryDoesNotNotifyOrIncrement() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = try tamperAlert(operation: .unlink)
        _ = store.ingest([alert])

        let replay = store.ingest([alert])

        XCTAssertEqual(replay.outcomes, [.suppressedByPolicy("duplicate event identifier")])
        XCTAssertTrue(replay.newlyActionable.isEmpty)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 1)
    }

    @MainActor
    func test_persistenceFailureDefersNotificationAndSuccessfulRetryDeliversExactlyOnce() throws {
        let store = IncidentStore(persistOnInit: false)
        let queue = DurableIncidentNotificationQueue()
        var writes: [UInt64] = []
        let snapshot = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: [], dismissalTombstones: [], expectedCooldowns: [:]
        ))
        try store.installPrivilegedSnapshot(snapshot) { _, generation in writes.append(generation) }
        let alert = try tamperAlert(operation: .unlink)

        let first = store.ingest([alert])
        guard case .persisted(let firstGeneration) = first.outcomes.first else {
            return XCTFail("Expected persisted outcome")
        }
        queue.stage(first.newlyActionable, for: firstGeneration)
        let retry = store.ingest([alert])
        guard case .persisted(let retryGeneration) = retry.outcomes.first else {
            return XCTFail("Expected retry persistence")
        }
        queue.stage(retry.newlyActionable, for: retryGeneration)
        store.confirmDurablePersistence(generation: retryGeneration)
        XCTAssertEqual(queue.confirm(generation: retryGeneration).count, 1)
        XCTAssertTrue(queue.confirm(generation: retryGeneration).isEmpty)
        XCTAssertEqual(writes, [firstGeneration, retryGeneration])
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 1)
    }

    @MainActor
    func test_reviewTierRepeatBehaviorIsUnchanged() {
        let store = IncidentStore(persistOnInit: false)
        let signal = ThreatSignal(
            source: .process, severity: .info, title: "Review activity", description: "Review only",
            context: ThreatSignalContext(metadata: [
                "class": "audit", "reason": "endpoint_management_observed",
                "rule": "endpoint_management_observed", "ruleTier": "review",
            ])
        )
        let first = ThreatAlert(
            score: 0.1,
            content: AlertContent(title: signal.title, description: signal.description, severity: .info, recommendedAction: "Review"),
            contributingSignals: [signal], timestamp: signal.timestamp
        )
        _ = store.ingest([first])
        let repeatSignal = ThreatSignal(
            source: .process, severity: .info, title: "Review activity", description: "Review only",
            context: ThreatSignalContext(metadata: [
                "class": "audit", "reason": "endpoint_management_observed",
                "rule": "endpoint_management_observed", "ruleTier": "review",
            ])
        )
        let repeatAlert = ThreatAlert(
            score: 0.1,
            content: AlertContent(
                title: repeatSignal.title,
                description: repeatSignal.description,
                severity: .info,
                recommendedAction: "Review"
            ),
            contributingSignals: [repeatSignal], timestamp: repeatSignal.timestamp
        )
        let result = store.ingest([repeatAlert])
        XCTAssertTrue(result.newlyActionable.isEmpty)
        XCTAssertEqual(result.outcomes, [.coalesced(2)], "Routine recurrences remain eligible for batching")
        XCTAssertEqual(store.incidents.first?.state, .new)
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
    }

    @MainActor
    func test_latestWinsBurstCoversAllWaitersAndDeliversThreeNotifications() async throws {
        let client = ExtensionXPCClient()
        let store = try privilegedStore()
        let queue = DurableIncidentNotificationQueue()
        let alerts = try [
            tamperAlert(operation: .unlink),
            tamperAlert(operation: .renameDestination),
            tamperAlert(operation: .openWrite),
        ]
        var generations: [UInt64] = []
        for alert in alerts {
            let result = store.ingest([alert])
            let generation = try XCTUnwrap(result.outcomes.first?.generation)
            generations.append(generation)
            queue.stage(result.newlyActionable, for: generation)
            client.registerIncidentWriteGenerationForTesting(generation)
        }
        let waiters = generations.map { generation in
            Task { @MainActor in await client.awaitIncidentStorePersistenceForTesting(generation: generation) }
        }
        await Task.yield()
        XCTAssertEqual(client.pendingIncidentWriteWaiterCount, 3)

        let finalGeneration = try XCTUnwrap(generations.last)
        client.completeIncidentWriteForTesting(through: finalGeneration, succeeded: true)
        store.confirmDurablePersistence(generation: finalGeneration)

        for (index, waiter) in waiters.enumerated() {
            let result = await waiter.value
            XCTAssertEqual(result.0, generations[index])
            XCTAssertEqual(result.1, true)
        }
        XCTAssertEqual(client.pendingIncidentWriteWaiterCount, 0)
        XCTAssertEqual(Set(queue.confirm(generation: finalGeneration).map(\.id)).count, 3)
        XCTAssertEqual(queue.pendingGenerationCount, 0)
    }

    @MainActor
    func test_failedLatestWinsBurstRetainsNotificationsUntilRetrySucceeds() async throws {
        let client = ExtensionXPCClient()
        let store = try privilegedStore()
        let queue = DurableIncidentNotificationQueue()
        let alerts = try [
            tamperAlert(operation: .unlink),
            tamperAlert(operation: .renameDestination),
            tamperAlert(operation: .openWrite),
        ]
        var failedWaiters: [Task<(UInt64, Bool)?, Never>] = []
        var failedThrough: UInt64 = 0
        for alert in alerts {
            let result = store.ingest([alert])
            let generation = try XCTUnwrap(result.outcomes.first?.generation)
            failedThrough = generation
            queue.stage(result.newlyActionable, for: generation)
            client.registerIncidentWriteGenerationForTesting(generation)
            failedWaiters.append(Task { @MainActor in
                await client.awaitIncidentStorePersistenceForTesting(generation: generation)
            })
        }
        await Task.yield()
        client.completeIncidentWriteForTesting(through: failedThrough, succeeded: false)
        for waiter in failedWaiters {
            let result = await waiter.value
            XCTAssertEqual(result?.1, false)
        }
        XCTAssertEqual(client.pendingIncidentWriteWaiterCount, 0)
        XCTAssertEqual(queue.pendingGenerationCount, 3)

        var retryWaiters: [Task<(UInt64, Bool)?, Never>] = []
        var successfulThrough: UInt64 = failedThrough
        for alert in alerts {
            let retry = store.ingest([alert])
            let generation = try XCTUnwrap(retry.outcomes.first?.generation)
            successfulThrough = generation
            queue.stage(retry.newlyActionable, for: generation)
            client.registerIncidentWriteGenerationForTesting(generation)
            retryWaiters.append(Task { @MainActor in
                await client.awaitIncidentStorePersistenceForTesting(generation: generation)
            })
        }
        await Task.yield()
        client.completeIncidentWriteForTesting(through: successfulThrough, succeeded: true)
        store.confirmDurablePersistence(generation: successfulThrough)
        for waiter in retryWaiters {
            let result = await waiter.value
            XCTAssertEqual(result?.1, true)
        }
        XCTAssertEqual(client.pendingIncidentWriteWaiterCount, 0)
        XCTAssertEqual(Set(queue.confirm(generation: successfulThrough).map(\.id)).count, 3)
        XCTAssertTrue(queue.confirm(generation: successfulThrough).isEmpty)
    }

    @MainActor
    func test_supersededCoalescedBurstDeliversFinalOccurrenceCountOnce() throws {
        let store = try privilegedStore()
        let queue = DurableIncidentNotificationQueue()
        for _ in 0..<3 {
            let result = store.ingest([try tamperAlert(operation: .unlink)])
            let generation = try XCTUnwrap(result.outcomes.first?.generation)
            queue.stage(result.newlyActionable, for: generation)
        }
        store.confirmDurablePersistence(generation: 3)
        let delivered = queue.confirm(generation: 3)
        XCTAssertEqual(delivered.count, 1)
        XCTAssertEqual(delivered.first?.occurrenceCount, 3)
    }

    @MainActor
    func test_failedWriteThenDistinctOccurrenceInsideWindowDeliversOnce() throws {
        var clock = Date(timeIntervalSince1970: 50_000)
        let store = try privilegedStore(now: { clock })
        let queue = DurableIncidentNotificationQueue()
        let first = store.ingest([try tamperAlert(operation: .unlink)])
        queue.stage(first.newlyActionable, for: 1)

        clock.addTimeInterval(60)
        let second = store.ingest([try tamperAlert(operation: .unlink)])
        queue.stage(second.newlyActionable, for: 2)
        store.confirmDurablePersistence(generation: 2)

        let delivered = queue.confirm(generation: 2)
        XCTAssertEqual(delivered.count, 1)
        XCTAssertEqual(delivered.first?.occurrenceCount, 2)
    }

    @MainActor
    func test_allowedProtectedIncidentReopensAfterAlwaysAllow() throws {
        let store = IncidentStore(persistOnInit: false)
        let first = try tamperAlert(operation: .unlink)
        _ = store.ingest([first])
        store.performAuthenticatedUserAction(.alwaysAllowed, alertID: first.id)
        _ = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(store.incidents.first?.reopenedAfterState, .allowed)
        XCTAssertEqual(store.incidents.first?.reopenedAfterState?.displayName, "Always Allow")
    }

    @MainActor
    func test_tamperNotificationBodyUsesCapitalizedSingularAndPluralWording() throws {
        let single = try tamperAlert(operation: .unlink)
        let signal = try XCTUnwrap(single.contributingSignals.first)
        XCTAssertEqual(
            NotificationManager.tamperNotificationBody(alert: single, signal: signal),
            "Delete by test-actor — attempted 1 time"
        )
        XCTAssertEqual(
            NotificationManager.tamperNotificationBody(
                alert: single.withOccurrenceCount(3), signal: signal
            ),
            "Delete by test-actor — attempted 3 times"
        )
    }

    @MainActor
    func test_resolvedProtectedTamperRemainsVisibleAsHistory() throws {
        let store = IncidentStore(persistOnInit: false)
        let alert = try tamperAlert(operation: .openWrite)
        _ = store.ingest([alert])
        store.performAuthenticatedUserAction(.resolved, alertID: alert.id)

        XCTAssertEqual(store.incidents.first?.state, .resolved)
        let simpleIDs = Set(SimpleActivityFeed.alertInputs(
            from: store.visibleAlerts,
            actionable: []
        ).map(\.id))
        let advancedIDs = Set(store.visibleAlerts.filter {
            $0.isVisibleInActiveAlerts(showInformational: true)
        }.map(\.id))
        XCTAssertEqual(simpleIDs, [alert.id])
        XCTAssertEqual(advancedIDs, simpleIDs)
    }

    @MainActor
    func test_allDeniedTamperOperationsProduceDistinctEvidence() throws {
        let store = IncidentStore(persistOnInit: false)
        for operation in TamperProtectedOperation.allCases {
            _ = store.ingest([try tamperAlert(operation: operation)])
        }
        XCTAssertEqual(store.incidents.count, TamperProtectedOperation.allCases.count)
    }

    @MainActor
    func test_sameTamperOperationCoalescesAndDifferentOperationDoesNot() throws {
        let store = IncidentStore(persistOnInit: false)
        _ = store.ingest([try tamperAlert(operation: .openWrite)])
        _ = store.ingest([try tamperAlert(operation: .openWrite)])
        _ = store.ingest([try tamperAlert(operation: .truncate)])

        XCTAssertEqual(store.incidents.count, 2)
        XCTAssertEqual(store.incidents.first {
            $0.alert.contributingSignals.first?.metadata["tamperOperation"] == TamperProtectedOperation.openWrite.rawValue
        }?.alert.occurrenceCount, 2)
    }


    @MainActor
    func testThrottledCountsRefreshOnlyAfterDurabilityWithoutAnotherBanner() throws {
        var clock = Date(timeIntervalSince1970: 40_000)
        let store = try privilegedStore(now: { clock })
        let first = store.ingest([try tamperAlert(operation: .unlink)])
        let id = try XCTUnwrap(first.newlyActionable.first?.id)
        var initial = first
        for _ in 0..<3 { initial = store.ingest([try tamperAlert(operation: .unlink)]) }
        store.confirmDurablePersistence(generation: try XCTUnwrap(initial.outcomes.first?.generation))
        let notifiedAt = clock
        if let generation = store.markNotificationDelivered(alertID: id, at: clock) {
            store.confirmDurablePersistence(generation: generation)
        }
        XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 4)
        var lastGeneration: UInt64 = 0
        let queue = DurableIncidentNotificationQueue()
        for _ in 0..<2 {
            clock.addTimeInterval(1)
            let update = store.ingest([try tamperAlert(operation: .unlink)])
            XCTAssertTrue(update.newlyActionable.isEmpty)
            XCTAssertEqual(update.notificationRefreshes.map(\.id), [id])
            lastGeneration = try XCTUnwrap(update.outcomes.first?.generation)
            queue.stageRefreshes(update.notificationRefreshes, for: lastGeneration)
        }
        XCTAssertTrue(queue.confirmRefreshes(generation: 0).isEmpty)
        let latest = try XCTUnwrap(store.incidents.first?.alert)
        // The queue releases the newest whole incident only at the confirmed generation.
        let all = queue.confirmRefreshes(generation: lastGeneration)
        XCTAssertEqual(all.count, 1)
        XCTAssertEqual(all.first?.id, id)
        XCTAssertEqual(all.first?.occurrenceCount, 6)
        XCTAssertEqual(latest.occurrenceCount, 6)
        XCTAssertEqual(store.incidents.first?.lastNotifiedAt, notifiedAt)
        XCTAssertTrue(queue.confirmRefreshes(generation: lastGeneration).isEmpty)
        clock.addTimeInterval(600)
        let reminder = store.ingest([try tamperAlert(operation: .unlink)])
        XCTAssertEqual(reminder.newlyActionable.map(\.id), [id])
        XCTAssertTrue(reminder.notificationRefreshes.isEmpty)
    }

    @MainActor
    func testSilentNotificationReplacementPreservesIDAndSuppressesForegroundDelivery() throws {
        let original = try tamperAlert(operation: .unlink)
        let alert = ThreatAlert(id: original.id, score: original.score,
            content: AlertContent(title: original.title, description: original.description,
                severity: original.severity, recommendedAction: original.recommendedAction),
            contributingSignals: original.contributingSignals,
            timestamp: original.timestamp, occurrenceCount: 6)
        let content = UNMutableNotificationContent()
        content.title = "Nick"
        content.body = "Old count"
        content.sound = .default
        content.userInfo = ["alertID": alert.id.uuidString, "nickOccurrenceCount": 4]
        let existing = UNNotificationRequest(identifier: alert.id.uuidString, content: content, trigger: nil)
        let replacement = try XCTUnwrap(NotificationManager.silentReplacement(for: alert, existing: existing))
        XCTAssertEqual(replacement.identifier, existing.identifier)
        XCTAssertTrue(replacement.content.body.contains("6 times"))
        XCTAssertNil(replacement.content.sound)
        XCTAssertEqual(replacement.content.interruptionLevel, .passive)
        XCTAssertTrue(NotificationManager.foregroundOptions(for: replacement.content).isEmpty)
        XCTAssertNil(NotificationManager.silentReplacement(for: alert, existing: replacement))
        XCTAssertNil(NotificationManager.silentReplacement(for: alert,
            existing: UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)))
    }

    @MainActor
    private func tamperAlert(operation: TamperProtectedOperation) throws -> ThreatAlert {
        let finding = try XCTUnwrap(ExtensionFinding(event: Self.tamperEvent(operation: operation)))
        return ThreatAlert(
            score: finding.score,
            content: AlertContent(
                title: finding.signal.title, description: finding.signal.description,
                severity: finding.signal.severity, recommendedAction: finding.recommendedAction
            ),
            contributingSignals: [finding.signal], timestamp: finding.signal.timestamp
        )
    }

    @MainActor
    private func privilegedStore(now: @escaping () -> Date = Date.init) throws -> IncidentStore {
        let store = IncidentStore(persistOnInit: false, now: now)
        let snapshot = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: [], dismissalTombstones: [], expectedCooldowns: [:]
        ))
        try store.installPrivilegedSnapshot(snapshot) { _, _ in
            // The helper returns an isolated in-memory store for focused tests.
        }
        return store
    }

    static func tamperEvent(
        operation: TamperProtectedOperation,
        target: String = "/Applications/Nick.app/test"
    ) -> ESEvent {
        ESEvent(
            eventType: .notifyWrite, processPath: "/usr/bin/test-actor",
            pid: 123, parentPid: 1, filePath: target, decision: .deny,
            threat: .init(
                threatName: "Nick protected path change blocked", threatFamily: "tamper",
                metadata: ["tamperOperation": operation.rawValue, "tamperTarget": target]
            )
        )
    }
}

private extension IncidentStorePersistenceTests {
    static func malwareAlert() -> ThreatAlert {
        let signal = ThreatSignal(
            source: .yara,
            severity: .high,
            title: "EICAR Anti-Malware Test File",
            description: "Nick found suspicious content on an external volume.",
            context: ThreatSignalContext(
                fileInfo: FileInfo(
                    path: "/Volumes/NickReadOnly/eicar.com", sha256Hash: "275a",
                    entropy: nil, signingStatus: nil, sizeBytes: 68
                ),
                metadata: ["reason": "usb_threat", "rule": "EICAR Anti-Malware Test File", "ruleTier": "protected"]
            )
        )
        return ThreatAlert(
            score: 0.92,
            content: AlertContent(
                title: signal.title, description: signal.description,
                severity: .high, recommendedAction: "Quarantine the file."
            ),
            contributingSignals: [signal], timestamp: signal.timestamp
        )
    }
}

