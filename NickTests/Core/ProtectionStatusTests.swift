import XCTest
@testable import Nick

final class ProtectionStatusTests: XCTestCase {
    @MainActor
    func testLocalMonitorNeedsConfirmedEndpointHealthAndStartupOffersNoFix() {
        final class Health { var value: EndpointHealth.Availability = .checking }
        let health = Health()
        let engine = SecurityEngine(endpointAvailability: { health.value })
        engine.activePipelineStatus = .running
        XCTAssertEqual(engine.protectionStatus.state, .checking)
        XCTAssertNotEqual(engine.menuBarAttentionState, .protected)
        let cards = ProtectionCard.cards(endpointActive: nil, networkState: .enabled,
                                         ransomwareShieldActive: false)
        XCTAssertEqual(cards.filter { $0.status == .checking }.count, 3)
        XCTAssertTrue(cards.allSatisfy { ProtectionFix.fix(for: $0, networkState: .enabled) == nil })
        health.value = .unavailable
        XCTAssertNotEqual(engine.menuBarAttentionState, .protected)
        XCTAssertEqual(engine.protectionStatus.state, .sensorProblem)
        health.value = .active
        XCTAssertNotEqual(engine.protectionStatus.state, .sensorProblem)
        XCTAssertNotEqual(engine.protectionStatus.state, .checking)
        engine.activePipelineStatus = .stopped
        XCTAssertEqual(engine.protectionStatus.state, .sensorProblem)
    }

    func testReviewedBlockPreservesOutcomeWithoutKeepingProtectionRed() throws {
        let alert = makeAlert(metadata: ["reason": "credential_store_access", "detectionKind": "credential-access", "endpointDecision": "deny"])
        let incident = SecurityIncident(key: "blocked", alert: alert, evidence: [], state: .reviewed)
        XCTAssertEqual(incident.displayStatus, .blocked)
        XCTAssertFalse(incident.requiresAttention)
        XCTAssertEqual(ProtectionStatus.evaluate(actionableAlerts: [], incidents: [incident],
            auditIssueCount: 0, sensorRunning: true).state, .protected)
        let restored = try JSONDecoder().decode(SecurityIncident.self, from: JSONEncoder().encode(incident))
        XCTAssertFalse(restored.requiresAttention)
        XCTAssertEqual(restored.displayStatus, .blocked)
    }

    func testSilentObservedReclassificationDoesNotRetainStaleReviewSeverity() {
        let old = makeAlert(metadata: ["reason": "system_discovery", "ruleTier": "review"])
        let current = makeAlert(metadata: ["reason": "system_discovery", "ruleTier": "observed", "deliveryLevel": "silent"], severity: .info)
        let merged = old.mergingOccurrence(current)
        XCTAssertEqual(merged.severity, .info)
        XCTAssertEqual(merged.score, current.score)
        XCTAssertEqual(merged.occurrenceCount, 2)
        let protected = makeAlert(metadata: ["ruleTier": "protected"], severity: .critical)
        XCTAssertEqual(protected.mergingOccurrence(current).severity, .critical)
    }

    func test_everyViewModelProducesIdenticalPresentationForEveryState() {
        let cases: [(ProtectionStatus.State, Int, String, String?)] = [
            (.checking, 0, "Checking protection", nil),
            (.protected, 0, "Protected", nil),
            (.attentionNeeded, 2, "Attention needed", "2 items need review"),
            (.threatBlocked, 2, "Threat blocked", "2 items"),
            (.remediationNeeded, 2, "Remediation needed", "2 items"),
            (.sensorProblem, 0, "Protection component unavailable", nil),
        ]

        for (state, count, headline, countText) in cases {
            let status = ProtectionStatus(state: state, count: count)
            let models: [any ProtectionStatusPresenting] = [
                SimpleHomeProtectionStatusModel(status: status),
                SimpleActivityProtectionStatusModel(status: status),
                AdvancedOverviewProtectionStatusModel(status: status),
                SmartScanProtectionStatusModel(status: status),
                SystemAuditProtectionStatusModel(status: status),
            ]
            let presentations = models.map(\.presentation)

            XCTAssertTrue(
                presentations.dropFirst().allSatisfy { $0 == presentations[0] },
                "Mismatch for \(state)"
            )
            XCTAssertEqual(presentations[0].headlineText, headline)
            XCTAssertEqual(presentations[0].countText, countText)
        }
    }

    func test_appTargetDoesNotContainFoundAThreatCopy() throws {
        let testsURL = URL(fileURLWithPath: #filePath)
        let projectRoot = testsURL
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let appRoot = projectRoot.appendingPathComponent("Nick", isDirectory: true)
        let enumerator = FileManager.default.enumerator(
            at: appRoot,
            includingPropertiesForKeys: [.isRegularFileKey],
            options: [.skipsHiddenFiles]
        )
        var matches: [String] = []
        while let url = enumerator?.nextObject() as? URL {
            guard ["swift", "strings", "plist"].contains(url.pathExtension.lowercased()),
                  let contents = try? String(contentsOf: url, encoding: .utf8),
                  contents.localizedCaseInsensitiveContains("found a threat")
            else { continue }
            matches.append(url.path)
        }
        XCTAssertTrue(matches.isEmpty, "Legacy copy remains in: \(matches)")
    }

    func test_sameInputsProduceSameStatusAndCountForEveryConsumer() {
        let alert = makeAlert(metadata: ["reason": "review_only"])
        let expected = ProtectionStatus.evaluate(
            actionableAlerts: [alert], incidents: [], auditIssueCount: 2, sensorRunning: true
        )
        let fiveViews = (0..<5).map { _ in
            ProtectionStatus.evaluate(
                actionableAlerts: [alert], incidents: [], auditIssueCount: 2, sensorRunning: true
            )
        }
        XCTAssertEqual(Set(fiveViews.map(\.state)), [expected.state])
        XCTAssertEqual(Set(fiveViews.map(\.count)), [3])
        XCTAssertEqual(expected.state, .attentionNeeded)
    }

    func test_observedOrReviewOnlyDoesNotClaimBlocked() {
        let alert = makeAlert(metadata: ["reason": "capture_device_active"])
        let status = ProtectionStatus.evaluate(
            actionableAlerts: [alert], incidents: [], auditIssueCount: 0, sensorRunning: true
        )
        XCTAssertEqual(status.state, .attentionNeeded)
    }

    func test_identifierAndLocaleCountFormatting() {
        XCTAssertEqual(DisplayNumber.identifier(50344), "50344")
        XCTAssertEqual(DisplayNumber.count(1308, locale: Locale(identifier: "en_US")), "1,308")
        XCTAssertEqual(DisplayNumber.count(1308, locale: Locale(identifier: "tr_TR")), "1.308")
    }

    func test_sensorProblemDoesNotInventAnIncidentCount() {
        let status = ProtectionStatus.evaluate(
            actionableAlerts: [], incidents: [], auditIssueCount: 0, sensorRunning: false
        )
        XCTAssertEqual(status.state, .sensorProblem)
        XCTAssertEqual(status.count, 0)
    }

    func testCriticalProtectedIncidentStaysRedAfterProcessEndsUntilUserReview() {
        let alert = makeAlert(
            metadata: ["reason": "curl_pipe_shell", "ruleTier": "protected"],
            severity: .critical
        )
        let automaticResolution = IncidentActionRecord(
            action: .resolved,
            actor: .automatic,
            timestamp: Date()
        )
        var incident = SecurityIncident(
            key: "critical",
            alert: alert,
            evidence: alert.contributingSignals.map(Evidence.init(signal:)),
            state: .resolved,
            actions: [automaticResolution]
        )

        XCTAssertEqual(incident.displayStatus, .needsReview)
        XCTAssertEqual(ProtectionStatus.evaluate(
            actionableAlerts: [],
            incidents: [incident],
            auditIssueCount: 0,
            sensorRunning: true
        ), ProtectionStatus(state: .remediationNeeded, count: 1))

        incident.actions.append(IncidentActionRecord(
            action: .reviewed,
            actor: .user,
            timestamp: Date()
        ))
        XCTAssertEqual(incident.displayStatus, .resolved)
        XCTAssertEqual(ProtectionStatus.evaluate(
            actionableAlerts: [],
            incidents: [incident],
            auditIssueCount: 0,
            sensorRunning: true
        ), ProtectionStatus(state: .protected, count: 0))
    }

    func testReviewTierIncidentUsesOrangeAttentionState() {
        let alert = makeAlert(
            metadata: ["reason": "credential_store_access", "ruleTier": "review"],
            severity: .medium
        )
        let incident = SecurityIncident(
            key: "review",
            alert: alert,
            evidence: alert.contributingSignals.map(Evidence.init(signal:))
        )
        XCTAssertEqual(ProtectionStatus.evaluate(
            actionableAlerts: [alert],
            incidents: [incident],
            auditIssueCount: 0,
            sensorRunning: true
        ), ProtectionStatus(state: .attentionNeeded, count: 1))
    }

    private func makeAlert(
        metadata: [String: String],
        severity: SignalSeverity = .medium
    ) -> ThreatAlert {
        let signal = ThreatSignal(
            source: .process,
            severity: severity,
            title: "Review activity",
            description: "Review activity",
            context: ThreatSignalContext(metadata: metadata)
        )
        return ThreatAlert(
            score: 0.5,
            content: AlertContent(
                title: "Review activity",
                description: "Review activity",
                severity: severity,
                recommendedAction: "Review"
            ),
            contributingSignals: [signal]
        )
    }
}
