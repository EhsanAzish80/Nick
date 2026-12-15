import XCTest
@testable import Nick

final class EndpointFileScannerTests: XCTestCase {
    func testFreshReassessmentBypassesOldDetectionWithoutInstallingAnAllowance() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let file = root.appendingPathComponent("ordinary")
        try Data("harmless reassessment fixture".utf8).write(to: file)
        try Data("rule current_clean { condition: false }".utf8).write(to: root.appendingPathComponent("current.yar"))
        let database = SignatureDatabase(path: root.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let engine = try YARAEngine(rulesDirectory: root.path)
        let scanner = FileScanner(signatureDB: database, yaraEngine: engine)
        let identity = try XCTUnwrap(FileIdentity(path: file.path))
        let hash = try XCTUnwrap(scanner.contentHash(path: file.path))
        scanner.cache.store(path: file.path, catalogRevision: database.catalogRevision,
            identity: identity, hash: hash, isThreat: true, mayBlock: true, patternScanCompleted: true)
        XCTAssertTrue(scanner.scan(filePath: file.path).isThreat)
        let fresh = scanner.scan(filePath: file.path, bypassCache: true)
        XCTAssertFalse(fresh.isThreat)
        XCTAssertTrue(fresh.patternScanCompleted)
        XCTAssertTrue(scanner.allPatternRulesLoaded)
        XCTAssertEqual(fresh.hash, hash)
        XCTAssertEqual(fresh.patternMatchCount, 0)
        XCTAssertFalse(scanner.cache.consumeOneTimeAllowance(path: file.path, identity: identity))
        XCTAssertFalse(try XCTUnwrap(scanner.cache.lookup(path: file.path, identity: identity)).isThreat)
    }

    func testReassessmentRetainsContextHintsButRejectsAnySignatureOrActionableFinding() {
        let hash = String(repeating: "a", count: 64)
        func result(threat: Bool = false) -> FileScanner.ScanResult {
            .init(filePath: "/synthetic", identity: nil, hash: hash, isThreat: threat,
                  mayBlock: false, threatName: nil, threatFamily: nil, isTestIndicator: false,
                  indicatorIdentifier: nil, patternScanCompleted: true, patternMatchCount: 3)
        }
        let contextual = result()
        XCTAssertTrue(contextual.permitsReassessment(expectedSHA256: hash, allRulesLoaded: true))
        XCTAssertEqual(contextual.patternMatchCount, 3, "Contextual evidence was not erased")
        XCTAssertFalse(contextual.permitsReassessment(expectedSHA256: String(repeating: "b", count: 64), allRulesLoaded: true))
        XCTAssertFalse(contextual.permitsReassessment(expectedSHA256: hash, allRulesLoaded: false))
        XCTAssertFalse(result(threat: true).permitsReassessment(expectedSHA256: hash, allRulesLoaded: true))
        var signature = result(); signature.remainingSignatureCount = 1
        XCTAssertFalse(signature.permitsReassessment(expectedSHA256: hash, allRulesLoaded: true))
        var incomplete = result(); incomplete.patternScanCompleted = false
        XCTAssertFalse(incomplete.permitsReassessment(expectedSHA256: hash, allRulesLoaded: true))
        var attachment = result(); attachment.attachmentReviewRule = "mail-context-match"
        XCTAssertFalse(attachment.permitsReassessment(expectedSHA256: hash, allRulesLoaded: true))
    }

    func testCommittedCatalogChangeRejectsLatePositiveAndNegativeScanWrites() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let path = root.appendingPathComponent("fixture").path
        try Data("harmless signed snapshot fixture".utf8).write(to: URL(fileURLWithPath: path))
        let database = SignatureDatabase(path: root.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let scanner = FileScanner(signatureDB: database)
        let identity = try XCTUnwrap(FileIdentity(path: path))
        let hash = try XCTUnwrap(scanner.contentHash(path: path))
        let indicator = ThreatIntelligenceBundlePayload.HashEntry(sha256: hash, name: "fixture", family: "test", severity: "high")

        // A hash-only negative also lives under an inode-based alias.
        XCTAssertNil(scanner.exactSignatureMatch(path: path, identity: identity))
        let cleanSnapshot = database.lookupSnapshot(hash: hash)
        XCTAssertNil(cleanSnapshot.match)
        try database.applySignedHashes([indicator], version: 1)
        XCTAssertTrue(try XCTUnwrap(scanner.exactSignatureMatch(path: path, identity: identity)).isThreat)
        XCTAssertNil(scanner.cache.store(path: path, catalogRevision: cleanSnapshot.revision, identity: identity,
            hash: hash, isThreat: false, patternScanCompleted: true))
        let beforeWithdrawal = try XCTUnwrap(scanner.preLaunchHashMatch(path: path, identity: identity))
        XCTAssertTrue(scanner.allowsEnforcement(of: beforeWithdrawal))

        // Rollback rejection and an identical generation retry keep the valid decision.
        XCTAssertThrowsError(try database.applySignedHashes([], version: 0))
        try database.applySignedHashes([indicator], version: 1)
        XCTAssertTrue(scanner.allowsEnforcement(of: beforeWithdrawal))
        try database.applySignedHashes([], version: 2)
        XCTAssertFalse(scanner.allowsEnforcement(of: beforeWithdrawal))
        XCTAssertNil(scanner.cache.store(path: path, catalogRevision: beforeWithdrawal.catalogRevision, identity: identity,
            hash: hash, isThreat: true, mayBlock: true))
        XCTAssertNil(scanner.cache.lookup(path: path, identity: identity))
        XCTAssertNil(scanner.preLaunchHashMatch(path: path, identity: identity))
        XCTAssertNil(scanner.exactSignatureMatch(path: path, identity: identity))
    }

    func testCatalogReplacementPreservesExplicitBlockAndSingleUseApproval() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: root) }
        let blocked = root.appendingPathComponent("blocked")
        let allowed = root.appendingPathComponent("allowed")
        let contents = Data("harmless user decision fixture".utf8)
        try contents.write(to: blocked)
        try contents.write(to: allowed)
        let database = SignatureDatabase(path: root.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let scanner = FileScanner(signatureDB: database)
        let hash = try XCTUnwrap(scanner.contentHash(path: blocked.path))
        let blockedIdentity = try XCTUnwrap(FileIdentity(path: blocked.path))
        let allowedIdentity = try XCTUnwrap(FileIdentity(path: allowed.path))
        try database.applySignedHashes([.init(sha256: hash, name: "fixture", family: "test", severity: "high")], version: 1)
        XCTAssertNotNil(scanner.preLaunchHashMatch(path: blocked.path, identity: blockedIdentity))
        XCTAssertNotNil(scanner.preLaunchHashMatch(path: allowed.path, identity: allowedIdentity))
        XCTAssertTrue(scanner.cache.blockReviewedFinding(path: blocked.path))
        guard case .allowed = scanner.cache.allowOnce(reviewedPath: allowed.path, authorizationPath: allowed.path,
            currentIdentity: allowedIdentity, currentHash: hash) else { return XCTFail("Expected a single-use approval") }

        try database.applySignedHashes([], version: 2)
        scanner.cache.invalidateAll()
        scanner.cache.store(path: blocked.path, catalogRevision: database.catalogRevision, identity: blockedIdentity,
                            hash: hash, isThreat: false, patternScanCompleted: true)
        let decision = try XCTUnwrap(scanner.cache.lookup(path: blocked.path, identity: blockedIdentity))
        XCTAssertTrue(decision.userBlocked)
        XCTAssertTrue(scanner.allowsEnforcement(of: decision))
        XCTAssertTrue(scanner.cache.consumeOneTimeAllowance(path: allowed.path, identity: allowedIdentity))
        XCTAssertFalse(scanner.cache.consumeOneTimeAllowance(path: allowed.path, identity: allowedIdentity))
    }

    func testIncompleteScanRetriesAnUnchangedFileAndFindsItsPattern() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("fixture")
        try Data("Nick harmless test marker".utf8).write(to: file)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let engine = try YARAEngine(rulesDirectory: directory.path)
        let scanner = FileScanner(signatureDB: database, yaraEngine: engine)
        let cache = scanner.cache

        let incomplete = scanner.scan(filePath: file.path)
        XCTAssertFalse(incomplete.hash.isEmpty)
        XCTAssertFalse(incomplete.patternScanCompleted)
        XCTAssertFalse(incomplete.isThreat)
        XCTAssertNil(cache.lookup(path: file.path))

        let rule = """
        rule nick_fixture_marker {
          meta:
            class = "signature"
            severity = "high"
          strings:
            $marker = "Nick harmless test marker"
          condition:
            $marker
        }
        """
        try rule.write(to: directory.appendingPathComponent("fixture.yar"), atomically: true, encoding: .utf8)
        let result = scanner.scan(filePath: file.path)
        XCTAssertEqual(result.identity, incomplete.identity)
        XCTAssertTrue(result.patternScanCompleted)
        XCTAssertTrue(result.isThreat)
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: file.path)).patternScanCompleted)

        let clean = directory.appendingPathComponent("other")
        try Data("unrelated".utf8).write(to: clean)
        XCTAssertFalse(scanner.scan(filePath: clean.path).isThreat)
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: clean.path)).patternScanCompleted)
    }

    func testUnavailablePatternsKeepPositiveHashAndDoNotCacheNegativeHash() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let file = directory.appendingPathComponent("fixture")
        try Data("Nick exact hash fixture".utf8).write(to: file)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let scanner = FileScanner(signatureDB: database)
        let cache = scanner.cache
        let incomplete = scanner.scan(filePath: file.path)
        XCTAssertFalse(incomplete.patternScanCompleted)
        XCTAssertNil(cache.lookup(path: file.path))
        database.upsert(hash: incomplete.hash, name: "fixture", family: "test", severity: "high")
        for _ in 0..<2 {
            let result = scanner.scan(filePath: file.path)
            XCTAssertTrue(result.isThreat)
            XCTAssertTrue(result.mayBlock)
            XCTAssertFalse(result.patternScanCompleted)
        }
        XCTAssertTrue(try XCTUnwrap(cache.lookup(path: file.path)).mayBlock)
    }

    func testBundledMailFindingsReachReviewWithoutAuthorizingRemediation() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        let rules = directory.appendingPathComponent("community")
        try FileManager.default.createDirectory(at: rules, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let ruleID = "nick_email_html_smuggling"
        let ruleFile = directory.appendingPathComponent(EmailAttachmentPolicy.ruleNamespace)
        let rule = """
        rule nick_email_html_smuggling {
            meta:
                class = "behavior"
                severity = "HIGH"
            strings:
                $marker = "harmless mail review fixture"
            condition:
                $marker
        }
        """
        try rule.write(to: ruleFile, atomically: true, encoding: .utf8)
        let engine = try YARAEngine(rulesDirectory: directory.path)
        try engine.reloadRules()
        XCTAssertFalse(engine.mailRulesReady)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let policy = StrictBlockingPolicy(configuration: .init(strictModeEnabled: true, blockingKillSwitch: false),
                                          signedRules: [.init(identifier: ruleID, confidence: .high, blockable: true)])
        let scanner = FileScanner(signatureDB: database, yaraEngine: engine, strictBlockingPolicy: policy)
        let file = directory.appendingPathComponent("message.html")
        try Data("harmless mail review fixture".utf8).write(to: file)

        let source = try XCTUnwrap(EmailAttachmentPolicy.source(for: "/Users/fixture/Library/Mail/V10/Attachments/message.html"))
        XCTAssertNil(EmailAttachmentPolicy.source(for: "/Users/fixture/project/Library/Mail/message.html"))
        XCTAssertNil(EmailAttachmentPolicy.source(for: "/Users/fixture/Library/Containers/com.readdle.SparkDesktopOther/message.html"))
        XCTAssertTrue(EmailAttachmentPolicy.candidateExtensions.contains("html"))
        for _ in 0..<2 {
            let result = scanner.scan(filePath: file.path)
            let event = try XCTUnwrap(result.attachmentReviewEvent(source: source, actorPath: "/mail", pid: 1, parentPID: 0))
            let finding = try XCTUnwrap(ExtensionFinding(event: event, signingResolver: { _ in .unknown }))
            XCTAssertEqual(finding.signal.metadata["ruleTier"], "review")
            XCTAssertEqual(finding.signal.metadata["rule"], ruleID)
            let mailEvent = ESEvent(eventType: .notifyWrite, processPath: "/mail", pid: 1, parentPid: 0,
                                    filePath: "/Users/fixture/Library/Mail/V10/Attachments/message.html",
                                    decision: .notApplicable,
                                    threat: .init(sha256: result.hash, threatName: event.threatName,
                                                  threatFamily: event.threatFamily, metadata: event.metadata))
            let delivered = try XCTUnwrap(ExtensionFinding(event: mailEvent, signingResolver: { _ in .unknown }))
            XCTAssertTrue(EvidenceRulePolicy.isMailHeuristicReview(delivered.signal))
            XCTAssertEqual(delivered.signal.severity, .medium)
            XCTAssertEqual(EvidenceRulePolicy.tier(for: delivered.signal, ruleClass: .behavior), .protectedDetection,
                           "Trusting the mail client must not suppress attachment evidence")

            XCTAssertFalse(result.isThreat)
            XCTAssertFalse(scanner.allowsAutomaticRemediation(of: result))
        }

        XCTAssertFalse(scanner.scan(filePath: file.path, maximumBytes: 1).patternScanCompleted)
        try Data("ordinary message".utf8).write(to: file)
        XCTAssertNil(scanner.scan(filePath: file.path).attachmentReviewRule)
        let other = directory.appendingPathComponent("ordinary.txt")
        try Data("harmless mail review fixture".utf8).write(to: other)
        XCTAssertNil(scanner.scan(filePath: other.path).attachmentReviewRule)

        let rest = EmailAttachmentPolicy.ruleFormats.keys.filter { $0 != ruleID }.map {
            "rule " + $0 + " { condition: false }"
        }.joined(separator: "\n")
        try (rule + "\n" + rest).write(to: ruleFile, atomically: true, encoding: .utf8)
        try engine.reloadRules()
        XCTAssertTrue(engine.mailRulesReady)
        try FileManager.default.moveItem(at: ruleFile, to: directory.appendingPathComponent("unrelated.yar"))
        try "rule broken { condition: }".write(to: ruleFile, atomically: true, encoding: .utf8)
        try engine.reloadRules()
        XCTAssertFalse(engine.mailRulesReady, "Same identifiers from another rule file do not establish readiness")
        try Data("harmless mail review fixture".utf8).write(to: file)
        let untrustedNamespace = scanner.scan(filePath: file.path)
        XCTAssertNil(untrustedNamespace.attachmentReviewRule)
        database.upsert(hash: untrustedNamespace.hash, name: "fixture exact match", family: "test", severity: "high")
        scanner.cache.invalidateAll()
        let exact = scanner.scan(filePath: file.path)
        XCTAssertTrue(exact.isThreat)
        XCTAssertTrue(scanner.allowsAutomaticRemediation(of: exact))
        XCTAssertNil(exact.attachmentReviewEvent(source: source, actorPath: "/mail", pid: 1, parentPID: 0))
    }

    @MainActor
    func testMailReviewScoreAndIndependentDetectionsSurviveIncidentPersistence() throws {
        let path = "/Users/fixture/Library/Mail/V10/Attachments/message.html"
        let observation = FileScanner.ScanResult(filePath: path, identity: nil, hash: String(repeating: "a", count: 64),
            isThreat: false, mayBlock: false, threatName: nil, threatFamily: nil,
            isTestIndicator: false, indicatorIdentifier: nil, patternScanCompleted: true,
            attachmentReviewRule: "nick_email_html_smuggling")
        let advisory = try XCTUnwrap(observation.attachmentReviewEvent(source: "Apple Mail",
                                     actorPath: "/mail", pid: 1, parentPID: 0))
        let exact = ESEvent(eventType: .notifyWrite, processPath: "/mail", pid: 1, parentPid: 0,
                            filePath: path, decision: .notApplicable,
                            threat: .init(sha256: observation.hash, threatName: "Exact fixture", threatFamily: "fixture"))
        let denied = ESEvent(eventType: .authOpen, processPath: "/mail", pid: 1, parentPid: 0,
                             filePath: path, decision: .deny,
                             threat: .init(sha256: observation.hash, threatName: "Blocked fixture", threatFamily: "fixture"))

        for (event, expectedSeverity, expectedScore) in [(advisory, SignalSeverity.medium, 0.35),
                                                        (exact, .high, 0.9), (denied, .critical, 0.98)] {
            let wire = try JSONDecoder().decode(Nick.ESEvent.self, from: JSONEncoder().encode(event))
            let finding = try XCTUnwrap(ExtensionFinding(event: wire, signingResolver: { _ in .unknown }))
            let store = IncidentStore(persistOnInit: false)
            var snapshot = try JSONEncoder().encode(IncidentStoreSnapshot(incidents: [], dismissalTombstones: [], expectedCooldowns: [:]))
            try store.installPrivilegedSnapshot(snapshot) { bytes, _ in snapshot = bytes }
            let alert = ThreatAlert(score: finding.score,
                content: .init(title: finding.signal.title, description: finding.signal.description,
                               severity: finding.signal.severity, recommendedAction: finding.recommendedAction),
                contributingSignals: [finding.signal], timestamp: finding.signal.timestamp)
            _ = store.ingest([alert])
            let reopened = IncidentStore(persistOnInit: false)
            try reopened.installPrivilegedSnapshot(snapshot) { _, _ in }
            let saved = try XCTUnwrap(reopened.incidents.first?.alert)
            XCTAssertEqual(saved.severity, expectedSeverity)
            XCTAssertEqual(saved.score, expectedScore)
            XCTAssertEqual(saved.contributingSignals.first?.severity, expectedSeverity)
            if event.id == advisory.id {
                let user = UserFacingAlertBuilder.shared.build(from: saved)
                XCTAssertEqual(user.severity, .warning)
                XCTAssertEqual(user.actions, [.showDetails])
                XCTAssertEqual(saved.recommendedAction, "Check the sender and the attachment before opening it.")
            }
        }
    }

    func testAutomaticRemediationUsesTheCurrentRuleApprovalAndSettings() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let fixture = directory.appendingPathComponent("fixture")
        try Data("harmless strict review fixture".utf8).write(to: fixture)
        try """
        rule fixture_signature {
            meta:
                class = "signature"
                severity = "HIGH"
            strings:
                $marker = "harmless strict review fixture"
            condition:
                $marker
        }
        """.write(to: directory.appendingPathComponent("fixture.yar"), atomically: true, encoding: .utf8)
        let database = SignatureDatabase(path: directory.appendingPathComponent("catalog.db").path, bundledCatalogURL: nil)
        let signed = ThreatIntelligenceBundlePayload.Rule(identifier: "fixture_signature", confidence: .high, blockable: true)
        let policy = StrictBlockingPolicy(configuration: .init(strictModeEnabled: true, blockingKillSwitch: false), signedRules: [signed])
        let scanner = FileScanner(signatureDB: database, yaraEngine: try YARAEngine(rulesDirectory: directory.path),
                                  strictBlockingPolicy: policy)
        let cache = scanner.cache
        let original = scanner.scan(filePath: fixture.path)
        let cached = scanner.scan(filePath: fixture.path)
        XCTAssertTrue(scanner.allowsAutomaticRemediation(of: original))
        policy.update(signedRules: [])
        XCTAssertFalse(scanner.allowsAutomaticRemediation(of: original))
        XCTAssertFalse(scanner.allowsAutomaticRemediation(of: cached))
        policy.update(signedRules: [signed])
        policy.update(settingsRecord: Data())
        XCTAssertFalse(scanner.allowsAutomaticRemediation(of: original))
        database.upsert(hash: original.hash, name: "exact fixture", family: "fixture", severity: "high")
        cache.invalidateAll()
        let exact = scanner.scan(filePath: fixture.path)
        XCTAssertTrue(scanner.allowsAutomaticRemediation(of: exact))
        let payload = try JSONSerialization.data(withJSONObject: ["strictModeEnabled": true, "blockingKillSwitch": true])
        policy.update(settingsRecord: try JSONEncoder().encode(PrivilegedIncidentStoreRecord(revision: 2, payload: payload)))
        XCTAssertFalse(scanner.allowsAutomaticRemediation(of: exact))
        XCTAssertFalse(scanner.allowsAutomaticRemediation(of: original))
    }
}
