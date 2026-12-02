// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class SimpleHomeModelTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_790_000_000)

    private func quarantine(_ name: String, hoursAgo: Double) -> QuarantineRecord {
        QuarantineRecord(
            id: UUID(),
            originalPath: "/Users/test/Downloads/\(name)",
            quarantinedPath: "/Library/Application Support/com.ehsanazish.nick/quarantine/x",
            hash: "abc",
            threatName: "YARA:osx_family",
            severity: "critical",
            quarantinedAt: now.addingTimeInterval(-hoursAgo * 3_600),
            processPath: "/Users/test/Downloads/\(name)",
            pid: 42
        )
    }

    // MARK: Hero

    func test_heroIsProtectedWithoutIssuesOrIncidents() {
        let hero = HomeHero.make(presentation: presentation(.protected), incident: nil, issues: [], websitesProtected: true,
                                 lastCheck: now.addingTimeInterval(-7_200), hadRecentWarnings: false, now: now)
        XCTAssertEqual(hero.state, .protected)
        XCTAssertEqual(hero.title, "Protected")
        XCTAssertEqual(hero.primaryTitle, "Run Quick Check")
        XCTAssertTrue(hero.body.contains("websites"))
    }

    func test_heroExplainsTheFirstRootCauseAndCountsTheRest() {
        let issues = AttentionIssue.issues(
            endpointProtectionActive: false, auditIssues: 2,
            persistenceIssues: 0, processIssues: 1, networkIssues: 0
        )
        let hero = HomeHero.make(presentation: presentation(.attentionNeeded, count: 3), incident: nil, issues: issues, websitesProtected: true,
                                 lastCheck: nil, hadRecentWarnings: false, now: now)
        XCTAssertEqual(hero.state, .attention)
        XCTAssertEqual(hero.title, "Attention needed · 3 items need review")
        XCTAssertTrue(hero.body.hasSuffix("…and 2 more things."))
        XCTAssertEqual(hero.primaryTitle, "Fix It")
        XCTAssertEqual(issues.first?.simpleFix, .openURL("x-apple.systempreferences:com.apple.LoginItems-Settings.extension"))
    }

    func test_blockedOutranksAttention() {
        let record = quarantine("PDF Converter Pro.app", hoursAgo: 1)
        let incident = HomeIncident.latest(presentedAlerts: [], quarantine: [record], seen: [], now: now)
        let issues = [AttentionIssue(kind: .realTimeProtection, count: 1)]
        let hero = HomeHero.make(presentation: presentation(.threatBlocked, count: 1), incident: incident, issues: issues, websitesProtected: true,
                                 lastCheck: nil, hadRecentWarnings: true, now: now)
        XCTAssertEqual(hero.state, .blocked)
        XCTAssertEqual(hero.title, "Threat blocked · 1 item")
        XCTAssertEqual(hero.secondaryTitle, "Delete It")
        XCTAssertTrue(hero.body.contains("PDF Converter Pro.app"))
        XCTAssertFalse(hero.body.contains("before it could do anything"))
    }

    func testRecentQuarantineButtonsTargetTheDisplayedRecordAcrossProtectionStates() throws {
        let record = quarantine("example.app", hoursAgo: 1)
        let incident = try XCTUnwrap(HomeIncident.latest(presentedAlerts: [], quarantine: [record], seen: [], now: now))
        for state: ProtectionStatus.State in [.protected, .sensorProblem, .threatBlocked] {
            let hero = HomeHero.make(presentation: presentation(state), incident: incident,
                issues: [AttentionIssue(kind: .realTimeProtection, count: 1)], websitesProtected: true,
                lastCheck: nil, hadRecentWarnings: false, now: now)
            XCTAssertEqual(hero.primaryAction, .review(incident))
            XCTAssertEqual(hero.secondaryAction, .confirmDelete(incident))
        }
    }

    func testStartupAndBlockedHistoryButtonsHaveDestinationsAndExplanations() {
        for state: ProtectionStatus.State in [.checking, .sensorProblem, .threatBlocked] {
            let hero = HomeHero.make(presentation: presentation(state), incident: nil, issues: [],
                websitesProtected: false, lastCheck: nil, hadRecentWarnings: false, now: now)
            XCTAssertEqual(hero.primaryAction, state == .threatBlocked ? .viewActivity : .viewProtection)
            guard case .explain(let detail) = hero.secondaryAction else {
                XCTFail("Expected an explanation for \(state)")
                continue
            }
            XCTAssertFalse(detail.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
        }
    }

    func test_incidentsExpireAfterADayAndOnceSeen() {
        let old = quarantine("old.app", hoursAgo: 30)
        XCTAssertNil(HomeIncident.latest(presentedAlerts: [], quarantine: [old], seen: [], now: now))

        let fresh = quarantine("fresh.app", hoursAgo: 2)
        let incident = HomeIncident.latest(presentedAlerts: [], quarantine: [fresh], seen: [], now: now)
        XCTAssertNotNil(incident)
        XCTAssertNil(HomeIncident.latest(presentedAlerts: [], quarantine: [fresh], seen: [incident!.id], now: now))
    }

    // MARK: Plain language

    func test_simpleCopyNeverContainsTechnicalTerms() {
        let banned = ["PID", "Team ID", "YARA", "rule", "signature", "%", "/Users/", "persistence", "process"]
        for kind in [AttentionIssue.Kind.realTimeProtection, .systemAudit, .persistence, .processes, .network, .findings] {
            let issue = AttentionIssue(kind: kind, count: 3)
            for text in [issue.simpleTitle, issue.simpleBody, issue.whyItMatters] {
                for term in banned {
                    XCTAssertFalse(text.localizedCaseInsensitiveContains(term), "\(kind): “\(term)” in “\(text)”")
                }
            }
        }
    }

    func test_unreviewedFindingPreventsProtectedHomeState() {
        let issues = AttentionIssue.issues(
            endpointProtectionActive: true,
            auditIssues: 0,
            persistenceIssues: 0,
            processIssues: 0,
            networkIssues: 0,
            unreviewedFindings: 1
        )
        let hero = HomeHero.make(
            presentation: presentation(.attentionNeeded, count: 1),
            incident: nil,
            issues: issues,
            websitesProtected: true,
            lastCheck: now,
            hadRecentWarnings: false,
            now: now
        )
        XCTAssertEqual(hero.state, .attention)
        XCTAssertEqual(hero.primaryTitle, "Fix It")
    }

    func test_sensorProblemWithNoIncidentsPointsToProtectionWithoutInventingWork() {
        let hero = HomeHero.make(
            presentation: presentation(.sensorProblem),
            incident: nil,
            issues: [],
            websitesProtected: false,
            lastCheck: nil,
            hadRecentWarnings: false,
            now: now
        )
        XCTAssertEqual(hero.state, .attention)
        XCTAssertEqual(hero.title, "Protection component unavailable")
        XCTAssertEqual(hero.primaryTitle, "View Protection")
        XCTAssertTrue(hero.body.contains("no incident items"))
    }

    func test_protectedFindingCannotProduceProtectedHomeState() {
        let signal = ThreatSignal(
            source: .persistence,
            severity: .medium,
            title: "Launch item with missing executable",
            description: "A startup item references a missing executable.",
            context: ThreatSignalContext(metadata: [
                "reason": "persist_executable_missing",
                "path": "/Users/test/Library/LaunchAgents/com.example.missing.plist",
            ])
        )
        let alert = ThreatAlert(
            score: 0.45,
            content: AlertContent(
                title: "Startup item points to a missing file",
                description: "A startup configuration references a missing file.",
                severity: .medium,
                recommendedAction: "Review the startup item."
            ),
            contributingSignals: [signal],
            timestamp: now
        )
        XCTAssertTrue(alert.isUserVisibleFinding)

        let issues = AttentionIssue.issues(
            endpointProtectionActive: true,
            auditIssues: 0,
            persistenceIssues: 0,
            processIssues: 0,
            networkIssues: 0,
            unreviewedFindings: alert.isUserVisibleFinding ? 1 : 0
        )
        let hero = HomeHero.make(
            presentation: presentation(.attentionNeeded, count: 1),
            incident: nil,
            issues: issues,
            websitesProtected: true,
            lastCheck: now,
            hadRecentWarnings: true,
            now: now
        )
        XCTAssertEqual(hero.state, .attention)
        XCTAssertEqual(hero.title, "Attention needed · 1 item needs review")
    }

    func test_advancedCopyIsUnchanged() {
        let issue = AttentionIssue(kind: .systemAudit, count: 1)
        XCTAssertEqual(issue.advancedTitle, "System Security needs attention")
        XCTAssertEqual(issue.advancedDetail, "1 system setting did not pass the latest audit.")
        XCTAssertEqual(issue.advancedSection, .systemAudit)
    }

    private func presentation(
        _ state: ProtectionStatus.State,
        count: Int = 0
    ) -> ProtectionStatusPresentation {
        ProtectionStatusPresentation(status: ProtectionStatus(state: state, count: count))
    }

    // MARK: Cards

    func test_cardsAlwaysUseAWord() {
        let cards = ProtectionCard.cards(endpointActive: false, networkState: .disabled, ransomwareShieldActive: false)
        XCTAssertEqual(cards.map(\.title), ["Apps & Downloads", "Websites & Email", "Files & Ransomware", "Camera & Microphone"])
        XCTAssertEqual(cards.map(\.status), [.paused, .off, .paused, .paused])
        XCTAssertTrue(cards.allSatisfy { !$0.status.rawValue.isEmpty })
    }

    func test_attachmentChecksPausedIsCalledOutWhenDestinationChecksAreOn() {
        let cards = ProtectionCard.cards(endpointActive: false, networkState: .enabled, ransomwareShieldActive: false)
        XCTAssertEqual(cards[1].status, .on)
        XCTAssertEqual(cards[1].detail, "Destination checks are on. Attachment checks are paused.")
    }

    // MARK: Mac settings

    func testUnknownRemoteLoginIsVisibleWithoutProducingAFixIssue() {
        func result(_ check: SystemCheckType, _ status: CheckStatus) -> SystemCheckResult {
            SystemCheckResult(id: UUID(), check: check, status: status, currentValue: "",
                              expectedValue: "", description: "", recommendation: nil)
        }
        let results = [result(.firewall, .pass), result(.remoteLogin, .unknown)]
        let summary = MacSettingsSummary.make(from: results)
        XCTAssertEqual(summary.total, 2)
        XCTAssertEqual(summary.onCount, 1)
        XCTAssertEqual(summary.unverifiedCount, 1)
        XCTAssertEqual(summary.segments, [true])
        XCTAssertEqual(summary.headline, "1 of 1 checked settings meet recommendations · 1 unverified")
        XCTAssertNil(summary.fix)
        XCTAssertTrue(AttentionIssue.issues(
            endpointProtectionActive: true,
            auditIssues: results.filter { $0.status.requiresAttention }.count,
            persistenceIssues: 0, processIssues: 0, networkIssues: 0).isEmpty)

        let enabled = [result(.firewall, .pass), result(.remoteLogin, .fail)]
        let enabledSummary = MacSettingsSummary.make(from: enabled)
        XCTAssertEqual(enabledSummary.fix?.title, "Turn Off Remote Login")
        XCTAssertEqual(enabled.filter { $0.status.requiresAttention }.count, 1)
        XCTAssertEqual(enabledSummary.segments, [true, false])
    }

    func testAllUnverifiedSettingsStayUnverifiedWithoutFailureSegments() {
        let result = SystemCheckResult(id: UUID(), check: .remoteLogin, status: .unknown,
            currentValue: "Unknown", expectedValue: "Disabled", description: "", recommendation: nil)
        let summary = MacSettingsSummary.make(from: [result])
        XCTAssertEqual(summary.headline, "Mac security settings couldn’t be verified")
        XCTAssertEqual(summary.unverifiedCount, 1)
        XCTAssertTrue(summary.segments.isEmpty)
        XCTAssertNil(summary.fix)
        XCTAssertTrue(CheckStatus.warning.requiresAttention)
    }

    func test_macSettingsPicksTheMostImportantFix() {
        func result(_ check: SystemCheckType, _ status: CheckStatus) -> SystemCheckResult {
            SystemCheckResult(id: UUID(), check: check, status: status, currentValue: "",
                              expectedValue: "", description: "", recommendation: nil)
        }
        let summary = MacSettingsSummary.make(from: [
            result(.sip, .pass), result(.firewall, .fail), result(.fileVault, .pass),
            result(.gatekeeper, .pass), result(.automaticUpdates, .warning),
            result(.xprotect, .pass), result(.remoteLogin, .pass),
        ])
        XCTAssertEqual(summary.headline, "5 of 7 recommended settings are on")
        XCTAssertEqual(summary.segments.filter { $0 }.count, 5)
        XCTAssertEqual(summary.fix?.title, "Turn On Firewall")
    }

    // MARK: Activity

    func test_routineChecksAreSummarisedPerDay() {
        let today = now.addingTimeInterval(-600)
        let scans = [
            ActivityEvent(timestamp: today, icon: "shield.checkered", iconColor: "blue",
                          title: "Full system scan completed", subtitle: "120 items checked · 0 threats", repeatCount: 5),
            ActivityEvent(timestamp: today.addingTimeInterval(-60), icon: "checkmark.shield", iconColor: "green",
                          title: "System audit complete", subtitle: "8 checks · 8 passed"),
        ]
        let lines = HomeActivityLine.recent(
            alerts: [], quarantine: [quarantine("bad.app", hoursAgo: 3)], activity: scans,
            checkedFileDates: [today, today.addingTimeInterval(-30)], now: now
        )
        XCTAssertEqual(lines.count, 3)
        XCTAssertTrue(lines.contains { $0.text == "Checked your Mac 5 times and found nothing harmful" && $0.isSummary })
        XCTAssertTrue(lines.contains { $0.text == "Checked 2 new apps and files" })
        XCTAssertTrue(lines.contains { $0.text == "Moved “bad.app” to Quarantine" && !$0.isSummary })
        XCTAssertFalse(lines.contains { $0.text.contains("audit") })
    }

    func test_activityUsesPreparedPresentationWithoutReclassifyingTechnicalEvidence() {
        let technical = ThreatAlert(
            score: 0.9,
            content: AlertContent(title: "Technical title", description: "Evidence",
                                  severity: .high, recommendedAction: "Review"),
            contributingSignals: [], timestamp: now
        )
        let prepared = UserFacingAlert(
            id: technical.id, headline: "Prepared headline", explanation: "Prepared explanation",
            assessment: "Needs review", recommendedAction: "Review", severity: .warning,
            actions: [], technicalDetail: technical, timestamp: now
        )
        let lines = HomeActivityLine.recent(
            presentedAlerts: [prepared], quarantine: [], activity: [], checkedFileDates: []
        )
        XCTAssertEqual(lines, [HomeActivityLine(
            id: "a-\(technical.id.uuidString)", text: "Warned you: Prepared headline",
            date: now, tone: .warning, icon: "exclamationmark.triangle"
        )])
    }

    func test_preparedActivityPreservesOrderingFilteringAndLimitAcrossUpdates() {
        let presentations = (0..<100).map { index in
            let date = now.addingTimeInterval(Double(index))
            let technical = ThreatAlert(
                score: 0.9,
                content: AlertContent(title: "Finding \(index)", description: "Evidence",
                                      severity: .high, recommendedAction: "Review"),
                contributingSignals: [], timestamp: date, occurrenceCount: index + 1
            )
            return UserFacingAlert(
                id: technical.id, headline: "Finding \(index)", explanation: "Evidence",
                assessment: "Review", recommendedAction: "Review",
                severity: index.isMultiple(of: 3) ? .safe : .critical,
                actions: [], technicalDetail: technical, timestamp: date
            )
        }
        let lines = HomeActivityLine.recent(
            presentedAlerts: presentations, quarantine: [], activity: [], checkedFileDates: [], limit: 5
        )
        XCTAssertEqual(lines.map(\.text), [98, 97, 95, 94, 92].map { "Detected: Finding \($0)" })
        XCTAssertTrue(lines.allSatisfy { $0.tone == .danger })
        XCTAssertEqual(Set(lines.map(\.id)).count, 5)
        XCTAssertTrue(HomeActivityLine.recent(
            presentedAlerts: [], quarantine: [], activity: [], checkedFileDates: []
        ).isEmpty)
    }

    @MainActor
    func test_resetClearsBothTechnicalAndPreparedHomeAlerts() async {
        let engine = SecurityEngine()
        let signal = ThreatSignal(
            source: .endpointSecurity, severity: .critical,
            title: "Download-to-shell command detected", description: "Synthetic test evidence",
            context: ThreatSignalContext(metadata: [
                "class": "behavior", "detectionKind": "lolbin-behavior", "rule": "curl_pipe_shell"
            ])
        )
        let alert = ThreatAlert(
            score: 0.9,
            content: AlertContent(title: signal.title, description: signal.description,
                                  severity: .critical, recommendedAction: "Review"),
            contributingSignals: [signal], timestamp: now
        )
        await engine.mergeAlerts([alert])
        XCTAssertFalse(engine.userFacingAlerts.isEmpty)
        XCTAssertEqual(engine.userFacingAlerts.map(\.id), engine.alerts.map(\.id))
        await engine.reset()
        XCTAssertTrue(engine.alerts.isEmpty)
        XCTAssertTrue(engine.userFacingAlerts.isEmpty)
    }

    @MainActor
    func testFullRetainedHomeHistoryMatchesPriorSelectionAndOrdering() throws {
        let history = (0..<IncidentStore.maximumPersistedIncidents).map { index in
            let title = "Synthetic finding \(index)"
            let signal = ThreatSignal(source: .endpointSecurity, severity: .high, title: title,
                                      description: "Local fixture", context: ThreatSignalContext(
                                        metadata: ["rule": "fixture_\(index)", "ruleTier": "protected"]))
            let alert = ThreatAlert(score: 0.9,
                                   content: AlertContent(title: title, description: title, severity: .high,
                                                         recommendedAction: "Review"),
                                   contributingSignals: [signal], timestamp: Date())
            return SecurityIncident(key: title, alert: alert, evidence: [],
                                    state: index.isMultiple(of: 3) ? .reviewed : .new)
        }
        let engine = SecurityEngine()
        let payload = try JSONEncoder().encode(IncidentStoreSnapshot(
            incidents: history, dismissalTombstones: [], expectedCooldowns: [:]))
        try engine.installPrivilegedIncidentStore(payload: payload, persistence: { _, _, _ in },
                                                 authorizer: { _, _ in .targetMissing }, removeLegacyState: false)
        XCTAssertEqual(engine.alerts.count, history.count)
        let start = ContinuousClock.now
        let reference = engine.alerts.filter { alert in
            engine.visibleIncidents.first { $0.alert.id == alert.id }?.requiresAttention == true
        }.map { UserFacingAlertBuilder.shared.build(from: $0) }
        let referenceTime = start.duration(to: .now)
        let indexedStart = ContinuousClock.now
        let actionable = engine.activeActionablePresentations
        let indexedTime = indexedStart.duration(to: .now)
        XCTAssertEqual(actionable.map(\.id), reference.map(\.id))
        XCTAssertEqual(actionable.map(\.headline), reference.map(\.headline))
        XCTAssertEqual(actionable.count, 66)
        print("Home selection, 100 incidents: prior \(referenceTime), indexed \(indexedTime)")
    }

    func test_dayFormatting() {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        XCTAssertEqual(HomeFormatting.day(now, now: now, calendar: calendar), "Today")
        XCTAssertEqual(HomeFormatting.day(now.addingTimeInterval(-86_400), now: now, calendar: calendar), "Yesterday")
    }
}
