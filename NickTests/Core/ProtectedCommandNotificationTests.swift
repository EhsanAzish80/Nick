import XCTest
@testable import Nick

@MainActor
final class ProtectedCommandNotificationTests: XCTestCase {
    func testAuthenticatedExactCommandPreferenceRetainsEvidenceAndDoesNotCoverChangedCommand() async throws {
        for ruleID in ["mktemp_execute", "system_binary_proxy"] {
            let store = IncidentStore(persistOnInit: false, identityValidator: { _, _, _ in true })
            let first = fixture(rule: ruleID)
            _ = await store.ingestValidatingPreferences([first])
            let candidate = await store.protectedNotificationPreference(for: first)
            let preference = try XCTUnwrap(candidate)
            store.performAuthenticatedUserAction(.reviewed, alertID: first.id,
                notificationPreferenceContext: preference.protectedNotificationContext)
            store.configure(trustedProcessList: TrustedProcessList(), suppressionRules: [preference])
            let repeated = await store.ingestValidatingPreferences([fixture(rule: ruleID)])
            XCTAssertTrue(repeated.newlyActionable.isEmpty)
            XCTAssertTrue(repeated.notificationRefreshes.isEmpty)
            XCTAssertEqual(store.incidents.first?.alert.occurrenceCount, 2)
            XCTAssertTrue(store.incidents.first?.alert.hasProtectedEvidence == true)
            XCTAssertFalse(store.incidents.first?.evidence.isEmpty ?? true)
            let changed = await store.ingestValidatingPreferences([fixture(rule: ruleID, command: "different payload")])
            XCTAssertEqual(changed.newlyActionable.count, 1)
        }
    }

    func testMissingRedactedTruncatedAndUnsignedContextsCannotBeQuieted() {
        for alert in [fixture(command: ""), fixture(command: "password=<redacted>"),
                      fixture(command: String(repeating: "x", count: 2_048)),
                      fixture(signing: .adHoc), fixture(signing: .unsigned),
                      fixture(extra: ["execTargetPath": "/different/tool"]),
                      fixture(extra: ["endpointDecision": "deny"]),
                      fixture(extra: ["response": "blocked"]),
                      fixture(extra: ["remediationStatus": "blocked"]), fixture(severity: .critical),
                      fixture(rule: "unknown_rule"), fixture(rule: "curl_pipe_shell")] {
            XCTAssertNil(SuppressionRule.protectedNotificationFingerprint(for: alert))
        }
    }

    func testValidationFailureAtCreationAndRepeatNeverQuietsCommand() async throws {
        let invalid = IncidentStore(persistOnInit: false, identityValidator: { _, _, _ in false })
        let refused = await invalid.protectedNotificationPreference(for: fixture())
        XCTAssertNil(refused)
        let valid = IncidentStore(persistOnInit: false, identityValidator: { _, _, _ in true })
        let prepared = await valid.protectedNotificationPreference(for: fixture())
        let rule = try XCTUnwrap(prepared)
        invalid.configure(trustedProcessList: TrustedProcessList(), suppressionRules: [rule])
        let result = await invalid.ingestValidatingPreferences([fixture()])
        XCTAssertEqual(result.newlyActionable.count, 1)
    }

    func testProcessMonitorCapturedArgvMustMatchActualRuleAndChangedArgumentsHaveDifferentScope() throws {
        let command = "f=$(mktemp); /bin/sh \"$f\""
        let first = fixture(source: .process, arguments: ["bash", "-c", command], command: "")
        XCTAssertNotNil(SuppressionRule.protectedNotificationFingerprint(for: first))
        let changed = fixture(source: .process, arguments: ["bash", "-c", command + "; echo changed"], command: "")
        XCTAssertNotEqual(SuppressionRule.protectedNotificationFingerprint(for: first),
                          SuppressionRule.protectedNotificationFingerprint(for: changed))
        XCTAssertNil(SuppressionRule.protectedNotificationFingerprint(for:
            fixture(source: .process, arguments: ["bash"], command: "")))
    }

    private func fixture(rule: String = "mktemp_execute", source: MonitorType = .endpointSecurity,
                         arguments: [String] = [], command: String? = nil,
                         signing: SigningStatus? = nil,
                         severity: SignalSeverity = .medium, extra: [String: String] = [:]) -> ThreatAlert {
        let path = rule == "system_binary_proxy" ? "/usr/bin/env" : "/bin/bash"
        let process = NickProcessInfo(pid: 42, path: path, name: "bash", parentPID: 1, parentName: "launchd",
            signingStatus: signing ?? .signed(teamID: "APPLE_PLATFORM",
                signingID: rule == "system_binary_proxy" ? "com.apple.env" : "com.apple.bash"), metadata: ProcessMetadata(arguments: arguments))
        var metadata = ["reason": rule, "rule": rule, "ruleTier": "protected", "response": "alert-only",
                        "matchedCommand": command ?? (rule == "system_binary_proxy" ? "env -i /bin/sh -c :" : "f=$(mktemp); sh $f"), "execTargetPath": path]
        metadata.merge(extra) { _, value in value }
        let signal = ThreatSignal(source: source, severity: severity, title: "Command observation",
            description: "Synthetic command", context: ThreatSignalContext(processInfo: process, metadata: metadata))
        return ThreatAlert(score: 0.6, content: AlertContent(title: signal.title, description: signal.description,
            severity: severity, recommendedAction: "Review"), contributingSignals: [signal])
    }
}
