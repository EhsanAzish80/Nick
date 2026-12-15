// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

@MainActor
final class XProtectAuditTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_797_307_200)
    private let installed = #"{"xprotect_bundle_version":"5377","xprotect_bundle_install_date":"2026-11-21T16:43:28Z"}"#
    private let offered = #"{"xprotect_update_version":"5377","xprotect_update_date":"2026-11-20T18:49:52Z"}"#

    func testReportedAppleVersionsAreCurrentRegardlessOfFileAge() {
        let evidence = XProtectAuditEvidence.parse(installed: installed, available: offered, checkedAt: now)
        let result = SystemAuditor.xprotectResult(evidence: evidence, now: now)
        XCTAssertEqual(result.status, .pass)
        XCTAssertFalse(result.status.requiresAttention)
        XCTAssertEqual(evidence.installedAt, ISO8601DateFormatter().date(from: "2026-11-21T16:43:28Z"))
        XCTAssertEqual(result.xprotectDisplayRows.map(\.label), ["Installed definition version", "Installed on", "Version offered by Apple", "Update check", "Checked on", "Provider"])
        XCTAssertEqual(result.xprotectDisplayRows[3].value, "Matches installed version")
        XCTAssertFalse(result.currentValue.contains("ago"))
    }

    func testNewerOfferedVersionStillWarnsWithCorrectAction() {
        let evidence = XProtectAuditEvidence.parse(installed: installed,
            available: #"{"xprotect_update_version":"5378"}"#, checkedAt: now)
        let result = SystemAuditor.xprotectResult(evidence: evidence, now: now)
        XCTAssertEqual(result.status, .warning)
        XCTAssertTrue(result.status.requiresAttention)
        XCTAssertTrue(result.description.contains("5378"))
        XCTAssertTrue(result.recommendation?.contains("General → Software Update") == true)
        XCTAssertEqual(result.xprotectDisplayRows[3].value, "Newer version available")
    }

    func testMissingFailedMalformedAndNonNumericEvidenceIsNeverAPass() {
        for value in [nil, "Command needs to be ran as root", "{}", "{", #"{"xprotect_update_version":5377}"#,
                      #"{"xprotect_update_version":"5377x"}"#, #"{"xprotect_update_version":"99999999999999999999"}"#] as [String?] {
            let evidence = XProtectAuditEvidence.parse(installed: installed, available: value, checkedAt: now)
            let result = SystemAuditor.xprotectResult(evidence: evidence, now: now)
            XCTAssertEqual(result.status, .unknown)
            XCTAssertNil(result.recommendation)
        }
        XCTAssertEqual(SystemAuditor.xprotectResult(evidence: nil, now: now).status, .unknown)
        XCTAssertNil(XProtectAuditEvidence.versionNumber("-1"))
    }

    func testStaleFutureAndLocallyAheadEvidenceCannotAssertCurrent() {
        let good = XProtectAuditEvidence.parse(installed: installed, available: offered, checkedAt: now)
        XCTAssertEqual(good.assessment(at: now.addingTimeInterval(3601)), .unverified)
        XCTAssertEqual(good.assessment(at: now.addingTimeInterval(-61)), .unverified)
        let ahead = XProtectAuditEvidence.parse(installed: installed, available: #"{"xprotect_update_version":"5376"}"#, checkedAt: now)
        XCTAssertEqual(ahead.assessment(at: now), .unverified)
    }

    func testLegacyResultDecodesWithoutNewEvidenceField() throws {
        let original = SystemCheckResult(id: UUID(), check: .xprotect, status: .warning,
            currentValue: "Version 5377 (updated 31d ago)", expectedValue: "Updated within 30 days",
            description: "Old result", recommendation: "Old advice")
        let decoded = try JSONDecoder().decode(SystemCheckResult.self, from: JSONEncoder().encode(original))
        XCTAssertNil(decoded.xprotectEvidence)
        XCTAssertEqual(decoded.xprotectDisplayRows[0].value, "Unavailable")
        XCTAssertEqual(decoded, original)
    }

    func testProbeCoalescesAndCachesSuccessAndFailure() async {
        actor Counts {
            var value = 0
            func next() { value += 1 }
            func count() -> Int { value }
        }
        let counts = Counts(), installed = installed, offered = offered, snapshotDate = now
        let probe = XProtectAuditProbe { query in
            await counts.next()
            try? await Task.sleep(for: .milliseconds(15))
            return query == .installed ? installed : offered
        }
        await withTaskGroup(of: XProtectAuditEvidence.self) { group in
            for _ in 0..<60 { group.addTask { await probe.snapshot(now: snapshotDate) } }
            for await result in group { XCTAssertEqual(result.assessment(at: now), .current) }
        }
        let coldCount = await counts.count()
        XCTAssertEqual(coldCount, 2)
        _ = await probe.snapshot(now: now.addingTimeInterval(120))
        let warmCount = await counts.count()
        XCTAssertEqual(warmCount, 2)
        _ = await probe.snapshot(now: now.addingTimeInterval(1801))
        let refreshedCount = await counts.count()
        XCTAssertEqual(refreshedCount, 4)

        let failureCounts = Counts()
        let failed = XProtectAuditProbe { _ in await failureCounts.next(); return nil }
        _ = await failed.snapshot(now: now)
        _ = await failed.snapshot(now: now.addingTimeInterval(59))
        let failWarm = await failureCounts.count()
        XCTAssertEqual(failWarm, 2)
        _ = await failed.snapshot(now: now.addingTimeInterval(61))
        let failRefresh = await failureCounts.count()
        XCTAssertEqual(failRefresh, 4)
    }

    func testOldAgeIncidentIsCorrectedWithoutChangingRawHistory() throws {
        let alert = legacyAlert()
        let copy = try JSONDecoder().decode(ThreatAlert.self, from: JSONEncoder().encode(alert))
        let incident = SecurityIncident(key: "xprotect", alert: copy, evidence: [])
        XCTAssertEqual(copy, alert)
        XCTAssertEqual(copy.occurrenceCount, 64)
        XCTAssertTrue(copy.isLegacyXProtectAgeOnly)
        XCTAssertEqual(incident.displayStatus, .observed)
        XCTAssertFalse(incident.requiresAttention)
        XCTAssertTrue(copy.presentationExplanation.contains("file timestamp"))
        XCTAssertFalse(copy.presentationExplanation.contains("unidentified process"))
        let presentation = UserFacingAlertBuilder.shared.build(from: copy)
        XCTAssertTrue(presentation.headline.contains("Earlier"))
        XCTAssertEqual(presentation.technicalDetail, alert)
        XCTAssertEqual(ProtectionStatus.evaluate(actionableAlerts: [], incidents: [incident], auditIssueCount: 0, sensorRunning: true).state, .protected)
    }

    func testMixedEvidenceAndRealUpdateWarningsRemainActionable() {
        let legacy = legacyAlert()
        let other = ThreatSignal(source: .systemAudit, severity: .medium, title: "Firewall disabled",
            description: "Disabled", context: .init(metadata: ["check": "firewall", "value": "Disabled"]))
        let mixed = ThreatAlert(score: 0.5, content: .init(title: legacy.title, description: "Mixed",
            severity: .medium, recommendedAction: "Review"), contributingSignals: legacy.contributingSignals + [other])
        XCTAssertFalse(mixed.isLegacyXProtectAgeOnly)
        XCTAssertEqual(IncidentDisplayStatus(alert: mixed), .needsReview)
        let modern = ThreatSignal(source: .systemAudit, severity: .medium, title: "XProtect update",
            description: "5378 available", context: .init(metadata: ["check": "xprotect", "value": "Version 5377"]))
        let real = ThreatAlert(score: 0.5, content: .init(title: "XProtect update available", description: modern.description,
            severity: .medium, recommendedAction: "Review Software Update"), contributingSignals: [modern])
        XCTAssertFalse(real.isLegacyXProtectAgeOnly)
        XCTAssertEqual(IncidentDisplayStatus(alert: real), .needsReview)
        XCTAssertTrue(UserFacingAlertBuilder.shared.build(from: real).explanation.contains("5378"))
    }

    private func legacyAlert() -> ThreatAlert {
        let signal = ThreatSignal(source: .systemAudit, severity: .medium,
            title: "XProtect Definitions: Version 5377 (updated 31d ago)", description: "Definitions should stay current.",
            context: .init(metadata: ["check": "xprotect", "value": "Version 5377 (updated 31d ago)"]))
        return ThreatAlert(score: 0.5, content: .init(title: "System hardening misconfiguration",
            description: "Old misconfiguration claim", severity: .medium, recommendedAction: "Privacy & Security",
            explanation: "One suspicious signal from an unidentified process"), contributingSignals: [signal], occurrenceCount: 64)
    }
}
