import XCTest
@testable import Nick

// IP fixtures use RFC 5737 documentation ranges; no live endpoints are contacted.
final class SimpleNetworkObservationCopyTests: XCTestCase {
    private func socket(_ name: String, ip: String, severity: SignalSeverity = .low) -> ThreatSignal {
        ThreatSignal(source: .network, severity: severity, title: "Outbound connection to raw IP",
            description: "Original socket evidence",
            context: .init(networkInfo: NetworkConnectionInfo(id: UUID(), pid: 13930,
                processName: name, transportProtocol: .tcp, localAddress: "192.0.2.90",
                localPort: 64276, remoteAddress: ip, remotePort: 443, state: .established),
                metadata: ["reason": "raw_ip_outbound"]))
    }

    private func alert(_ signals: [ThreatSignal], severity: SignalSeverity = .low) -> ThreatAlert {
        ThreatAlert(score: 0.35, content: .init(title: "Outbound connection to raw IP address",
            description: "Process(es) '' connected without DNS resolution.", severity: severity,
            recommendedAction: "Original recommendation"), contributingSignals: signals)
    }

    func testLegacySocketRecordsNameAppAndDestinationWithoutChangingEvidence() throws {
        for (name, ip) in [("Slack Helper", "198.51.100.97"), ("Slack Helper", "203.0.113.26"),
                           ("Slack Helper", "203.0.113.15"), ("amsengagementd", "198.51.100.6")] {
            let original = alert([socket(name, ip: ip)])
            let stored = try JSONDecoder().decode(ThreatAlert.self, from: JSONEncoder().encode(original))
            let result = UserFacingAlertBuilder.shared.build(from: stored)
            XCTAssertEqual(result.headline, "\(name) connected to \(ip)")
            XCTAssertTrue(result.explanation.contains("does not show whether the app used DNS"))
            XCTAssertFalse(result.explanation.contains("malware communication"))
            XCTAssertEqual(result.severity, .safe)
            XCTAssertEqual(result.assessment, "Network activity observed")
            XCTAssertTrue(result.recommendedAction.hasPrefix("No action is needed"))
            XCTAssertEqual(result.technicalDetail, original)
            XCTAssertEqual(result.timestamp, original.timestamp)
            XCTAssertEqual(result.id, original.id)
            XCTAssertEqual(stored, original)
        }
    }

    func testCurrentInformationalSocketGetsSameNeutralPresentation() {
        let result = UserFacingAlertBuilder.shared.build(from: alert([
            socket("Slack Helper", ip: "203.0.113.4", severity: .info)
        ], severity: .info))
        XCTAssertEqual(result.severity, .safe)
        XCTAssertFalse(result.headline.contains("unusual"))
        XCTAssertFalse(result.headline.contains("unidentified"))
    }

    func testIndependentKnownThreatIsNotDowngradedBySocketObservation() {
        let known = ThreatSignal(source: .network, severity: .critical, title: "Known destination",
            description: "Independent indicator match", context: .init(metadata: [
                "reason": "network_extension_knownThreat", "appIdentifier": "com.spotify.client",
                "destination": "indicator.example.test"]))
        let result = UserFacingAlertBuilder.shared.build(from: alert([
            socket("Slack Helper", ip: "203.0.113.5"), known
        ], severity: .critical))
        XCTAssertEqual(result.headline, "Known dangerous destination")
        XCTAssertEqual(result.severity, .critical)
        XCTAssertEqual(result.assessment, "Known threat")
        XCTAssertTrue(result.explanation.contains("indicator.example.test"))
    }

    func testIndependentPhishingFindingRetainsReview() {
        let phishing = ThreatSignal(source: .network, severity: .medium, title: "Phishing heuristic",
            description: "Independent heuristic", context: .init(metadata: [
                "reason": "network_extension_scamGuardian", "appIdentifier": "com.spotify.client",
                "destination": "phishing.example.test"]))
        let result = UserFacingAlertBuilder.shared.build(from: alert([
            socket("Slack Helper", ip: "203.0.113.6"), phishing
        ], severity: .medium))
        XCTAssertEqual(result.headline, "Possible phishing destination")
        XCTAssertEqual(result.severity, .warning)
        XCTAssertEqual(result.assessment, "Needs your review")
    }

    func testElevatedSocketFindingIsNotDowngraded() {
        let result = UserFacingAlertBuilder.shared.build(from: alert([
            socket("Example Helper", ip: "203.0.113.8", severity: .high)
        ], severity: .high))
        XCTAssertEqual(result.severity, .critical)
        XCTAssertEqual(result.assessment, "Needs your review")
    }

    func testOtherSuspiciousNetworkEvidenceDoesNotTakeSocketOnlyBranch() {
        let independent = ThreatSignal(source: .network, severity: .high, title: "Independent finding",
            description: "Separate suspicious evidence", context: .init(metadata: ["reason": "reverse_shell"]))
        let result = UserFacingAlertBuilder.shared.build(from: alert([
            socket("Example Helper", ip: "203.0.113.7"), independent
        ], severity: .critical))
        XCTAssertEqual(result.severity, .critical)
        XCTAssertEqual(result.assessment, "Needs your review")
        XCTAssertFalse(result.recommendedAction.hasPrefix("No action"))
    }
}
