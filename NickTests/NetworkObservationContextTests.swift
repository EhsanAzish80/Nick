import XCTest
@testable import Nick

// IP fixtures use RFC 5737 documentation ranges; no live endpoints are contacted.
final class NetworkObservationContextTests: XCTestCase {
    private func connection(_ name: String, address: String, port: Int = 443) -> NetworkConnectionInfo {
        NetworkConnectionInfo(id: UUID(), pid: 13930, processName: name,
            transportProtocol: .tcp, localAddress: "192.0.2.90", localPort: 64276,
            remoteAddress: address, remotePort: port, state: .established)
    }

    private func observation(_ name: String, address: String, severity: SignalSeverity = .low) -> ThreatSignal {
        ThreatSignal(source: .network, severity: severity, title: "Outbound connection to raw IP",
            description: "Retained socket evidence",
            context: ThreatSignalContext(networkInfo: connection(name, address: address),
                metadata: ["reason": "raw_ip_outbound"]))
    }

    func testReportedEndpointsRemainNamedInformationalEvidence() throws {
        for (name, ip) in [("Slack Helper", "198.51.100.97"), ("Slack Helper", "203.0.113.26"),
                           ("Slack Helper", "203.0.113.15"), ("amsengagementd", "198.51.100.6")] {
            let signals = ConnectionScanner().signals(from: [connection(name, address: ip)])
            let signal = try XCTUnwrap(signals.first)
            XCTAssertEqual(signal.severity, .info)
            XCTAssertEqual(signal.networkInfo?.processName, name)
            XCTAssertEqual(signal.metadata["dnsResolution"], "unknown")
            let rule = try XCTUnwrap(CorrelationRule.standard.first { $0.name == "raw_ip_outbound" })
            let alert = try XCTUnwrap(rule.evaluate(signals))
            XCTAssertEqual(alert.severity, .info)
            XCTAssertTrue(alert.description.contains(name))
            XCTAssertTrue(alert.description.contains(ip))
            XCTAssertTrue(alert.description.contains("whether the app used DNS is unknown"))
            XCTAssertFalse(alert.description.contains("without DNS resolution"))
        }
    }

    func testLegacyNetworkOnlySignalsAndUncommonPortFeaturesDoNotClaimDNSBypass() throws {
        let rule = try XCTUnwrap(CorrelationRule.standard.first { $0.name == "raw_ip_outbound" })
        let alert = try XCTUnwrap(rule.evaluate([observation("Slack Helper", address: "203.0.113.15")]))
        let explanation = ExplanationPromptBuilder().buildTemplatedExplanation(for: alert,
            topFeatures: [("net_remote_is_raw_ip", 0.8), ("net_uses_uncommon_port", 0.8)])
        XCTAssertTrue(explanation.contains("Slack Helper"))
        XCTAssertFalse(explanation.contains("unidentified process"))
        XCTAssertFalse(explanation.contains("command-and-control"))
        XCTAssertTrue(explanation.contains("whether the app used DNS is unknown"))
        XCTAssertEqual(alert.contributingSignals.count, 1)
        let prompt = ExplanationPromptBuilder().buildPrompt(for: alert, topFeatures: [])
        XCTAssertTrue(prompt.contains("Slack Helper"))
        XCTAssertTrue(prompt.contains("13930"))
        XCTAssertTrue(prompt.contains("Do not infer DNS bypass"))
    }

    func testMissingProcessNameUsesNonemptyFallback() throws {
        let rule = try XCTUnwrap(CorrelationRule.standard.first { $0.name == "raw_ip_outbound" })
        let alert = try XCTUnwrap(rule.evaluate([observation("", address: "203.0.113.10")]))
        XCTAssertTrue(alert.description.hasPrefix("A process connected"))
    }

    func testGenericNetworkExplanationUsesSocketProcessName() {
        let signal = ThreatSignal(source: .network, severity: .high, title: "Suspicious destination",
            description: "Independent suspicious evidence",
            context: ThreatSignalContext(networkInfo: connection("Example Helper", address: "203.0.113.20"),
                metadata: ["reason": "independent-network-finding"]))
        let alert = ThreatAlert(score: 0.8,
            content: AlertContent(title: signal.title, description: signal.description,
                severity: .high, recommendedAction: "Review this connection."),
            contributingSignals: [signal])
        let explanation = ExplanationPromptBuilder().buildTemplatedExplanation(for: alert, topFeatures: [])
        XCTAssertTrue(explanation.contains("Example Helper"))
        XCTAssertFalse(explanation.contains("unidentified process"))
    }

    func testInformationalEndpointDoesNotSuppressIndependentReverseShell() async throws {
        let conn = connection("bash", address: "203.0.113.30", port: 4444)
        let proc = NickProcessInfo(pid: conn.pid, path: "/bin/bash", name: "bash", parentPID: 1,
            parentName: "", signingStatus: .unsigned,
            metadata: ProcessMetadata(user: "user", startTime: Date(), arguments: []))
        let suspicious = ReverseShellDetector.signals(from: [proc], connections: [conn])
        XCTAssertTrue(suspicious.contains { $0.metadata["reason"] == "reverse_shell" && $0.severity == .high })
        let correlator = ThreatCorrelator()
        await correlator.ingest(suspicious + [observation("Slack Helper", address: "203.0.113.15")])
        let alerts = await correlator.correlate()
        XCTAssertTrue(alerts.contains { $0.title == "Potential reverse shell detected" && $0.severity == .critical })
        XCTAssertTrue(alerts.contains { $0.title == "Outbound connection observed" && $0.severity == .info })
    }
}
