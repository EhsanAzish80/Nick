import XCTest
@testable import Nick

private actor ScanInvocationCounter {
    private(set) var value = 0
    func increment() { value += 1 }
}

@MainActor
final class DeepScannerLifecycleTests: XCTestCase {
    func testNotarizationFallbackIsScopedToInstalledFrameworks() {
        XCTAssertEqual(
            DeepScanner.installedFrameworkAppPath(
                "/Applications/Example.app/Contents/Frameworks/Any.framework/Versions/A/Any"
            ),
            "/Applications/Example.app"
        )
        XCTAssertNil(DeepScanner.installedFrameworkAppPath(
            "/Users/test/Downloads/Example.app/Contents/Frameworks/Any.framework/Versions/A/Any"
        ))
        XCTAssertNil(DeepScanner.installedFrameworkAppPath(
            "/Applications/Example.app/Contents/Resources/Any.framework/Versions/A/Any"
        ))
    }

    func test_validatedCodeSoftensOnlyBroadBehaviorWithoutRiskyOrigin() {
        let behavior = YARAMatch(
            ruleName: "broad_behavior",
            tags: [],
            filePath: "/Applications/Example.app/Contents/MacOS/Example",
            metadata: ["class": "behavior", "severity": "high"]
        )
        let signature = YARAMatch(
            ruleName: "known_family",
            tags: [],
            filePath: behavior.filePath,
            metadata: ["class": "signature", "severity": "high"]
        )
        let validated = DeepScanner.FileTrustContext(
            isValidatedCode: true,
            isApplePlatform: false,
            hasQuarantineOrigin: false,
            isRiskyWritableLocation: false
        )
        XCTAssertEqual(DeepScanner.classify(match: behavior, fileTrust: validated), .likelySafe)
        XCTAssertEqual(DeepScanner.classify(match: signature, fileTrust: validated), .threat)

        let quarantined = DeepScanner.FileTrustContext(
            isValidatedCode: true,
            isApplePlatform: false,
            hasQuarantineOrigin: true,
            isRiskyWritableLocation: false
        )
        XCTAssertNotEqual(DeepScanner.classify(match: behavior, fileTrust: quarantined), .likelySafe)
    }

    func test_validatedNickBundleIsSkippedWithoutAnyScanCandidate() throws {
        let root = try makeAppFixture(name: "Anything.app", bundleIdentifier: "com.ehsanazish.nick")
        let queue = CandidateQueue()

        DeepScanner.enumerateCandidates(
            into: queue,
            scanRoots: [root.deletingLastPathComponent().path],
            nickBundleValidator: { _ in .valid }
        )

        XCTAssertTrue(drain(queue).isEmpty)
    }

    func test_modifiedNickBundleIsScannedAndProducesIntegrityFailureCandidate() throws {
        let app = try makeAppFixture(name: "Renamed.app", bundleIdentifier: "com.ehsanazish.nick")
        let queue = CandidateQueue()

        DeepScanner.enumerateCandidates(
            into: queue,
            scanRoots: [app.deletingLastPathComponent().path],
            nickBundleValidator: { _ in .invalid }
        )

        let candidates = drain(queue)
        XCTAssertTrue(candidates.contains {
            DeepScanner.canonicalPath($0.path) == DeepScanner.canonicalPath(app.path)
                && $0.kind == .nickBundleSignatureFailure
        })
        XCTAssertTrue(candidates.contains { $0.kind == .file && $0.path.hasSuffix("/Contents/MacOS/Fixture") })
    }

    func test_copiedNickInfoPlistDoesNotExcludeUnrelatedApp() throws {
        let app = try makeAppFixture(name: "Unrelated.app", bundleIdentifier: "com.ehsanazish.nick")
        let queue = CandidateQueue()

        DeepScanner.enumerateCandidates(
            into: queue,
            scanRoots: [app.deletingLastPathComponent().path],
            nickBundleValidator: { _ in .notNick }
        )

        XCTAssertTrue(drain(queue).contains { $0.path.hasSuffix("/Contents/MacOS/Fixture") })
    }

    func test_otherTeamAtNickPathIsScannedNormally() throws {
        let app = try makeAppFixture(name: "Nick.app", bundleIdentifier: "com.ehsanazish.nick")
        let queue = CandidateQueue()

        DeepScanner.enumerateCandidates(
            into: queue,
            scanRoots: [app.deletingLastPathComponent().path],
            nickBundleValidator: { _ in .notNick }
        )

        let candidates = drain(queue)
        XCTAssertFalse(candidates.contains { $0.kind == .nickBundleSignatureFailure })
        XCTAssertTrue(candidates.contains { $0.path.hasSuffix("/Contents/MacOS/Fixture") })
    }

    func test_nickRequirementBindsDeveloperIDTeamAndSigningIdentifier() {
        XCTAssertEqual(
            SignatureValidator.nickAppRequirement,
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[subject.OU] = \"UXGW5V3BY6\" and identifier \"com.ehsanazish.nick\""
        )
    }

    func test_nickBundleIntegrityFailureIsProtectedAndNotQuarantinable() {
        let signal = DeepScanner.nickBundleIntegrityFailureSignal(bundlePath: "/Applications/Nick.app")

        XCTAssertEqual(signal.title, "Nick's app bundle failed signature validation")
        XCTAssertEqual(signal.severity, .critical)
        XCTAssertEqual(signal.metadata["quarantineEligible"], "false")
        XCTAssertEqual(signal.metadata["remediation"], "reinstall-official-package")
        XCTAssertNil(signal.fileInfo)
        XCTAssertEqual(
            EvidenceRulePolicy.tier(for: signal, ruleClass: EvidenceRuleClass(signal: signal)),
            .protectedDetection
        )
    }

    func test_securityEngineOwnsStableDeepScanner() {
        let engine = SecurityEngine()
        let initialScanner = engine.deepScanner
        let subsequentScanner = engine.deepScanner

        XCTAssertTrue(initialScanner === subsequentScanner)
        XCTAssertTrue(initialScanner.engine === engine)
    }

    func test_resetResultsKeepsScannerReadyForNavigationReuse() {
        let scanner = DeepScanner()

        scanner.resetResults()

        XCTAssertFalse(scanner.isScanning)
        XCTAssertFalse(scanner.isPaused)
        XCTAssertFalse(scanner.isCancelling)
        XCTAssertFalse(scanner.hasCompletedScan)
        XCTAssertTrue(scanner.results.isEmpty)
        XCTAssertTrue(scanner.resultVerdicts.isEmpty)
    }

    func test_verifiedRepositorySourceIsDevelopmentArtifact() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let source = root.appendingPathComponent("Sources/Example.swift")
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent(".git", isDirectory: true),
            withIntermediateDirectories: true
        )
        try Data("ref: refs/heads/main\n".utf8).write(to: root.appendingPathComponent(".git/HEAD"))
        try FileManager.default.createDirectory(
            at: source.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data().write(to: source)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }

        let match = YARAMatch(
            ruleName: "macos_launch_constraints_bypass",
            tags: [],
            filePath: source.path,
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
        XCTAssertEqual(
            DeepScanner.classify(match: match, approvedDevelopmentRoots: [root.path]),
            .developmentArtifact
        )
    }

    func test_emailHeuristicInServiceWorkerCacheIsApplicationData() {
        let match = YARAMatch(
            ruleName: "nick_email_html_smuggling",
            tags: ["email", "html_smuggling"],
            filePath: "/Users/test/Library/Application Support/Codex/Default/Partitions/codex-browser-app/Service Worker/CacheStorage/cache/item_0",
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .applicationData)
    }

    func test_officeMacroHeuristicInBundledJavaScriptIsContextMismatch() {
        let match = YARAMatch(
            ruleName: "nick_email_office_macro_dropper",
            tags: ["email", "macro"],
            filePath: "/Applications/Visual Studio Code.app/Contents/Resources/@github/copilot/app.js",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertFalse(DeepScanner.isEmailRuleApplicable(match.ruleName, to: match.filePath))
        XCTAssertEqual(DeepScanner.classify(match: match), .applicationData)
    }

    func test_officeMacroHeuristicRemainsActionableForMacroDocument() {
        let match = YARAMatch(
            ruleName: "nick_email_office_macro_dropper",
            tags: ["email", "macro"],
            filePath: "/Users/test/Downloads/invoice.docm",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertTrue(DeepScanner.isEmailRuleApplicable(match.ruleName, to: match.filePath))
        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_htmlSmugglingHeuristicDoesNotApplyToTestBinary() {
        let match = YARAMatch(
            ruleName: "nick_email_html_smuggling",
            tags: ["email", "html_smuggling"],
            filePath: "/private/tmp/NickTests.xctest/Contents/MacOS/NickTests",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .applicationData)
    }

    func test_behaviorHeuristicInServiceWorkerCacheIsApplicationData() {
        let match = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: ["antidebug"],
            filePath: "/Users/test/Library/Application Support/Codex/Default/Partitions/codex-browser-app/Service Worker/CacheStorage/cache/item_1",
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .applicationData)
    }

    func test_behaviorHeuristicInGoogleUpdaterCRXCacheIsApplicationData() {
        let match = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: ["antidebug"],
            filePath: "/Users/test/Library/Application Support/Google/GoogleUpdater/crx_cache/package",
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .applicationData)
    }

    func test_sourceNamedPathWithoutRepositoryEvidenceRemainsSuspicious() {
        let match = YARAMatch(
            ruleName: "macos_reverse_shell",
            tags: ["backdoor"],
            filePath: "/Users/test/Projects/Tool/Sources/Examples/ReverseShell.swift",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_reverseShellOutsideDevelopmentContextRemainsSuspicious() {
        let match = YARAMatch(
            ruleName: "macos_reverse_shell",
            tags: ["backdoor"],
            filePath: "/Users/test/Downloads/update.command",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_signedBinaryDoesNotDowngradeBehaviorMatch() {
        let match = YARAMatch(
            ruleName: "macos_reverse_shell",
            tags: ["backdoor"],
            filePath: "/bin/ls",
            metadata: ["severity": "HIGH"]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_verifiedHomebrewKegDowngradesOnlyBehavioralRule() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let keg = root.appendingPathComponent("sample/1.0", isDirectory: true)
        let executable = keg.appendingPathComponent("bin/sample")
        try FileManager.default.createDirectory(
            at: executable.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data().write(to: executable)
        try Data("{}".utf8).write(to: keg.appendingPathComponent("INSTALL_RECEIPT.json"))
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }

        XCTAssertTrue(DeepScanner.isVerifiedHomebrewArtifact(
            executable.path,
            cellarRoots: [root.path]
        ))

        let behavioral = YARAMatch(
            ruleName: "macos_keychain_access",
            tags: [],
            filePath: executable.path,
            metadata: ["severity": "medium"]
        )
        let concrete = YARAMatch(
            ruleName: "osx_known_malware_family",
            tags: ["malware"],
            filePath: executable.path,
            metadata: ["severity": "critical"]
        )
        XCTAssertEqual(
            DeepScanner.classify(match: behavioral, cellarRoots: [root.path]),
            .likelySafe
        )
        XCTAssertEqual(
            DeepScanner.classify(match: concrete, cellarRoots: [root.path]),
            .threat
        )
    }

    func test_homebrewLookalikeWithoutReceiptRemainsSuspicious() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let executable = root.appendingPathComponent("sample/1.0/bin/sample")
        try FileManager.default.createDirectory(
            at: executable.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data().write(to: executable)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }

        XCTAssertFalse(DeepScanner.isVerifiedHomebrewArtifact(
            executable.path,
            cellarRoots: [root.path]
        ))
    }

    func test_launchPropertyListsAreScannedButGenericPropertyListsAreNot() {
        XCTAssertTrue(DeepScanner.shouldScanFile(
            path: "/Library/LaunchAgents/com.example.agent.plist",
            scanRoot: "/Library/LaunchAgents",
            isExecutable: false
        ))
        XCTAssertFalse(DeepScanner.shouldScanFile(
            path: "/Library/Application Support/Example/config.plist",
            scanRoot: "/Library/Application Support",
            isExecutable: false
        ))
        XCTAssertTrue(DeepScanner.shouldScanFile(
            path: "/opt/homebrew/bin/tool",
            scanRoot: "/opt/homebrew/bin",
            isExecutable: true
        ))
    }

    func test_declaredMediumSeverityIsNotPromotedToHigh() {
        let match = YARAMatch(
            ruleName: "macos_network_proxy_intercept",
            tags: [],
            filePath: "/tmp/tool",
            metadata: ["severity": "medium"]
        )

        XCTAssertEqual(DeepScanner.signalSeverity(for: match), .medium)
    }

    func test_criticalTagFallbackIsCaseInsensitive() {
        let match = YARAMatch(
            ruleName: "test_rule",
            tags: ["Critical"],
            filePath: "/tmp/tool",
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.signalSeverity(for: match), .critical)
    }

    func test_missingSeverityDefaultsToMedium() {
        let match = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: [],
            filePath: "/tmp/tool",
            metadata: [:]
        )

        XCTAssertEqual(DeepScanner.signalSeverity(for: match), .medium)
    }

    func test_concreteSignatureCannotBeDowngradedByDevelopmentPath() {
        let match = YARAMatch(
            ruleName: "osx_known_malware_family",
            tags: ["malware"],
            filePath: "/Users/test/Projects/SafeTool/Tests/payload",
            metadata: ["severity": "critical"]
        )

        XCTAssertEqual(DeepScanner.classify(match: match), .threat)
        XCTAssertFalse(DeepScanner.canIgnore(match: match))
    }

    func test_onlyNonCriticalBehavioralMatchesCanBeIgnored() {
        let behavioral = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: [],
            filePath: "/tmp/tool",
            metadata: ["severity": "medium"]
        )
        let criticalBehavioral = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: [],
            filePath: "/tmp/tool",
            metadata: ["severity": "critical"]
        )

        XCTAssertTrue(DeepScanner.canIgnore(match: behavioral))
        XCTAssertFalse(DeepScanner.canIgnore(match: criticalBehavioral))
    }

    func test_behavioralRulesInRecognizedBuildArtifactsAreDevelopmentContext() throws {
        // Xcode's default per-user DerivedData location.
        let defaultDerivedData = "/Users/test/Library/Developer/Xcode/DerivedData/App/Build/Products/Debug/App"
        XCTAssertEqual(
            DeepScanner.classify(match: behaviorMatch(defaultDerivedData)),
            .developmentArtifact
        )

        // A custom -derivedDataPath is trusted only with Xcode's root metadata.
        let derivedRoot = try makeTemporaryDirectory("Nick44Analyze")
        let info: [String: Any] = ["WorkspacePath": "/Users/test/Projects/Nick/Nick.xcodeproj"]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: derivedRoot.appendingPathComponent("info.plist"))
        let dwarf = derivedRoot.appendingPathComponent(
            "SourcePackages/artifacts/sparkle/Sparkle.framework.dSYM/Contents/Resources/DWARF/Sparkle"
        )
        XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(dwarf.path)), .developmentArtifact)

        // SwiftPM scratch directory verified by workspace-state.json.
        let scratch = try makeTemporaryDirectory("swiftpm-10417-test-build")
        try Data("{}".utf8).write(to: scratch.appendingPathComponent("workspace-state.json"))
        let checkout = scratch.appendingPathComponent("checkouts/swift-build/Tests/Fixture.swift")
        XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(checkout.path)), .developmentArtifact)
    }

    func test_buildLayoutNameWithoutToolMetadataRemainsSuspicious() throws {
        let root = try makeTemporaryDirectory("dropper")
        for relative in [".build/payload", "Build/Products/payload", "SourcePackages/checkouts/x/payload"] {
            let path = root.appendingPathComponent(relative).path
            XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(path)), .suspicious, relative)
        }
    }

    func test_emptyGitDirectoryIsNotRepositoryEvidence() throws {
        let root = try makeTemporaryDirectory("fake-repo")
        try FileManager.default.createDirectory(
            at: root.appendingPathComponent(".git"), withIntermediateDirectories: true
        )
        let payload = root.appendingPathComponent("bin/payload")
        XCTAssertFalse(DeepScanner.isVerifiedDevelopmentContext(payload.path))
        XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(payload.path)), .suspicious)
    }

    func test_dotfilesRepositoryInHomeDoesNotCoverWholeHome() throws {
        let home = try makeTemporaryDirectory("home")
        try FileManager.default.createDirectory(
            at: home.appendingPathComponent(".git"), withIntermediateDirectories: true
        )
        try Data("ref: refs/heads/main\n".utf8).write(to: home.appendingPathComponent(".git/HEAD"))
        let desktopPayload = home.appendingPathComponent("Desktop/stuff/payload").path
        XCTAssertFalse(DeepScanner.isVerifiedDevelopmentContext(desktopPayload, homeDirectory: home.path))

        // A real project below home still counts.
        let project = home.appendingPathComponent("Projects/App")
        try FileManager.default.createDirectory(at: project, withIntermediateDirectories: true)
        try Data().write(to: project.appendingPathComponent("Package.swift"))
        let source = project.appendingPathComponent("Sources/App/main.swift").path
        XCTAssertFalse(DeepScanner.isVerifiedDevelopmentContext(source, homeDirectory: home.path))
        XCTAssertTrue(DeepScanner.isVerifiedDevelopmentContext(
            source,
            homeDirectory: home.path,
            approvedRoots: [project.path]
        ))
        XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(source)), .suspicious)
        XCTAssertEqual(
            DeepScanner.classify(match: behaviorMatch(source), approvedDevelopmentRoots: [project.path]),
            .developmentArtifact
        )
    }

    func test_persistenceAndDropLocationsNeverReceiveDevelopmentDowngrade() throws {
        let repo = try makeTemporaryDirectory("repo")
        try Data().write(to: repo.appendingPathComponent("Package.swift"))
        for relative in ["Library/LaunchAgents/com.x.plist", "Downloads/payload", "Library/Application Support/x/payload"] {
            let path = repo.appendingPathComponent(relative).path
            XCTAssertFalse(DeepScanner.isVerifiedDevelopmentContext(path), relative)
            XCTAssertEqual(DeepScanner.classify(match: behaviorMatch(path)), .suspicious, relative)
        }
    }

    func test_extensionlessFilesAreScannedOnlyForExecutableContent() {
        XCTAssertTrue(DeepScanner.shouldScanFile(
            path: "/Users/test/Library/Application Support/x/agent",
            scanRoot: "/Users/test/Library/Application Support",
            isExecutable: false,
            contentKind: { _ in .machO }
        ))
        XCTAssertTrue(DeepScanner.shouldScanFile(
            path: "/Users/Shared/.hidden/run",
            scanRoot: "/Users/Shared",
            isExecutable: false,
            contentKind: { _ in .script }
        ))
        XCTAssertFalse(DeepScanner.shouldScanFile(
            path: "/Users/test/Library/Application Support/Chrome/Default/Code Cache/js/f_0001",
            scanRoot: "/Users/test/Library/Application Support",
            isExecutable: false,
            contentKind: { _ in .other }
        ))
    }

    func test_ruleClassMetadataOverridesLegacyList() {
        let declaredBehavior = YARAMatch(
            ruleName: "osx_new_generic_rule", tags: [],
            filePath: "/private/tmp/unknown/payload",
            metadata: ["severity": "high", "class": "behavior"]
        )
        XCTAssertEqual(DeepScanner.classify(match: declaredBehavior), .suspicious)
        XCTAssertTrue(DeepScanner.canIgnore(match: declaredBehavior))

        let declaredSignature = YARAMatch(
            ruleName: "macos_reverse_shell", tags: [],
            filePath: "/Users/test/Library/Developer/Xcode/DerivedData/X/Build/Products/Debug/X",
            metadata: ["severity": "high", "class": "signature"]
        )
        XCTAssertEqual(DeepScanner.classify(match: declaredSignature), .threat)
    }

    private func behaviorMatch(_ path: String) -> YARAMatch {
        YARAMatch(ruleName: "macos_mass_file_rename", tags: [], filePath: path, metadata: ["severity": "high"])
    }

    private func makeTemporaryDirectory(_ name: String) throws -> URL {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("\(UUID().uuidString)-\(name)", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: root) }
        return root
    }

    private func makeAppFixture(name: String, bundleIdentifier: String) throws -> URL {
        let root = try makeTemporaryDirectory("app-fixture")
        let app = root.appendingPathComponent(name, isDirectory: true)
        let executable = app.appendingPathComponent("Contents/MacOS/Fixture")
        try FileManager.default.createDirectory(
            at: executable.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data("#!/bin/sh\nexit 0\n".utf8).write(to: executable)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: executable.path)
        let info: [String: Any] = [
            "CFBundleIdentifier": bundleIdentifier,
            "CFBundleExecutable": "Fixture",
        ]
        let plist = try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
        try plist.write(to: app.appendingPathComponent("Contents/Info.plist"))
        return app
    }

    private func drain(_ queue: CandidateQueue) -> [DeepScanner.Candidate] {
        var candidates: [DeepScanner.Candidate] = []
        while true {
            switch queue.pop() {
            case .item(let candidate): candidates.append(candidate)
            case .finished: return candidates
            case .empty: continue
            }
        }
    }

    func test_genericTemporaryPayloadRemainsSuspicious() {
        let match = YARAMatch(
            ruleName: "macos_reverse_shell", tags: [],
            filePath: "/private/tmp/unknown/payload.command",
            metadata: ["severity": "critical"]
        )
        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_swiftPMArtifactCacheWithWorkspaceStateIsDevelopmentContext() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString + "-packages", isDirectory: true)
        let binary = root.appendingPathComponent(
            "artifacts/vendor/Library.xcframework/ios-arm64/Library.framework/Library"
        )
        try FileManager.default.createDirectory(
            at: binary.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data("{}".utf8).write(to: root.appendingPathComponent("workspace-state.json"))
        try Data().write(to: binary)
        defer { try? FileManager.default.removeItem(at: root) }

        let match = YARAMatch(
            ruleName: "macos_ptrace_antidebug", tags: [], filePath: binary.path,
            metadata: ["severity": "high"]
        )
        XCTAssertTrue(DeepScanner.isVerifiedSwiftPMWorkspaceArtifact(binary.path))
        XCTAssertEqual(DeepScanner.classify(match: match), .developmentArtifact)
    }

    func test_swiftPMScratchProductsWithWorkspaceStateAreDevelopmentContext() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("swiftpm-" + UUID().uuidString, isDirectory: true)
        let binary = root.appendingPathComponent("out/Products/Debug/swift-build")
        try FileManager.default.createDirectory(
            at: binary.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data("{}".utf8).write(to: root.appendingPathComponent("workspace-state.json"))
        try Data().write(to: binary)
        defer { try? FileManager.default.removeItem(at: root) }

        let match = YARAMatch(
            ruleName: "macos_launch_constraints_bypass", tags: [], filePath: binary.path,
            metadata: ["severity": "high"]
        )
        XCTAssertTrue(DeepScanner.isVerifiedSwiftPMWorkspaceArtifact(binary.path))
        XCTAssertEqual(DeepScanner.classify(match: match), .developmentArtifact)
    }

    func test_lookalikeArtifactPathWithoutWorkspaceStateRemainsSuspicious() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        let binary = root.appendingPathComponent("artifacts/vendor/payload")
        try FileManager.default.createDirectory(
            at: binary.deletingLastPathComponent(),
            withIntermediateDirectories: true
        )
        try Data().write(to: binary)
        defer { try? FileManager.default.removeItem(at: root) }

        let match = YARAMatch(
            ruleName: "macos_ptrace_antidebug", tags: [], filePath: binary.path,
            metadata: ["severity": "high"]
        )
        XCTAssertFalse(DeepScanner.isVerifiedSwiftPMWorkspaceArtifact(binary.path))
        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_signedShellDoesNotMakeLaunchItemSafe() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let plist = root.appendingPathComponent("com.example.signed.plist")
        let value: [String: Any] = ["Label": "com.example.signed", "ProgramArguments": ["/bin/sh", "-c", "exit 0"]]
        let data = try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
        try data.write(to: plist)
        defer { try? FileManager.default.removeItem(at: root) }
        let match = YARAMatch(ruleName: "macos_launchagent_install", tags: [], filePath: plist.path, metadata: ["severity": "high"])
        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_launchItemWithMissingTargetRemainsSuspicious() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("Library/LaunchAgents", isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        let plist = root.appendingPathComponent("com.example.missing.plist")
        let value: [String: Any] = ["Label": "com.example.missing", "Program": "/private/tmp/no-such-executable"]
        let data = try PropertyListSerialization.data(fromPropertyList: value, format: .xml, options: 0)
        try data.write(to: plist)
        defer { try? FileManager.default.removeItem(at: root) }
        let match = YARAMatch(ruleName: "macos_launchagent_install", tags: [], filePath: plist.path, metadata: ["severity": "high"])
        XCTAssertEqual(DeepScanner.classify(match: match), .suspicious)
    }

    func test_containerMatchingRejectsLookalikeIdentifier() {
        XCTAssertTrue(DeepScanner.containerIdentifier(
            "group.net.whatsapp.WhatsApp.shared",
            matchesBundleIdentifier: "net.whatsapp.WhatsApp"
        ))
        XCTAssertFalse(DeepScanner.containerIdentifier(
            "group.net.whatsapp.WhatsApp.shared.attacker",
            matchesBundleIdentifier: "net.whatsapp.WhatsApp"
        ))
        XCTAssertFalse(DeepScanner.containerIdentifier(
            "com.apple.Safari.evil",
            matchesBundleIdentifier: "com.apple.Safari"
        ))
    }

    func test_matchKeyIncludesRuleAndCanonicalPath() {
        let first = YARAMatch(ruleName: "rule_a", tags: [], filePath: "/tmp/item", metadata: [:])
        let same = YARAMatch(ruleName: "rule_a", tags: [], filePath: "/private/tmp/item", metadata: [:])
        let otherRule = YARAMatch(ruleName: "rule_b", tags: [], filePath: "/tmp/item", metadata: [:])

        XCTAssertEqual(DeepScanner.matchKey(for: first), DeepScanner.matchKey(for: same))
        XCTAssertNotEqual(DeepScanner.matchKey(for: first), DeepScanner.matchKey(for: otherRule))
    }

    func test_canonicalScanPathsRemoveTmpAliasAndExactDuplicates() {
        let paths = DeepScanner.canonicalUniquePaths([
            "/tmp/example", "/private/tmp/example", "/private/tmp/example",
        ])

        XCTAssertEqual(paths.count, 1)
    }

    func test_duplicateRuleAndCanonicalPathIsReportedOnce() {
        let matches = [
            YARAMatch(ruleName: "rule", tags: [], filePath: "/tmp/example", metadata: [:]),
            YARAMatch(ruleName: "rule", tags: [], filePath: "/private/tmp/example", metadata: [:]),
            YARAMatch(ruleName: "other_rule", tags: [], filePath: "/private/tmp/example", metadata: [:]),
        ]

        XCTAssertEqual(DeepScanner.uniqueMatches(matches).count, 2)
    }

    func test_everyBundledRuleDeclaresSeverityAndClass() throws {
        let testFile = URL(fileURLWithPath: #filePath)
        let projectRoot = testFile.deletingLastPathComponent().deletingLastPathComponent()
        let rulesRoot = projectRoot.appendingPathComponent("Rules", isDirectory: true)
        let enumerator = try XCTUnwrap(FileManager.default.enumerator(at: rulesRoot, includingPropertiesForKeys: nil))
        let ruleFiles = enumerator.compactMap { $0 as? URL }.filter { $0.pathExtension == "yar" }
        XCTAssertFalse(ruleFiles.isEmpty)

        let rulePattern = try NSRegularExpression(
            pattern: #"(?ms)^rule\s+([A-Za-z0-9_]+).*?\{(.*?)(?=^rule\s+|\z)"#
        )
        let severityPattern = try NSRegularExpression(
            pattern: #"(?m)^\s*severity\s*=\s*"(?:INFO|LOW|MEDIUM|HIGH|CRITICAL)"\s*$"#
        )
        let classPattern = try NSRegularExpression(
            pattern: #"(?m)^\s*class\s*=\s*"(?:signature|behavior)"\s*$"#
        )
        var checkedRules = 0
        var missing: [String] = []

        for file in ruleFiles {
            let source = try String(contentsOf: file, encoding: .utf8)
            let range = NSRange(source.startIndex..., in: source)
            for match in rulePattern.matches(in: source, range: range) {
                checkedRules += 1
                let name = Range(match.range(at: 1), in: source).map { String(source[$0]) } ?? file.lastPathComponent
                let body = Range(match.range(at: 2), in: source).map { String(source[$0]) } ?? ""
                let bodyRange = NSRange(body.startIndex..., in: body)
                if severityPattern.firstMatch(in: body, range: bodyRange) == nil
                    || classPattern.firstMatch(in: body, range: bodyRange) == nil {
                    missing.append(name)
                }
            }
        }

        XCTAssertGreaterThan(checkedRules, 0)
        XCTAssertTrue(missing.isEmpty, "Rules missing explicit severity or class: \(missing.joined(separator: ", "))")
    }

    func test_startIsSynchronousAndRejectsOverlappingScan() async {
        let scanner = DeepScanner()
        let counter = ScanInvocationCounter()

        scanner.start(onlyOnPower: false, candidateFiles: ["/tmp/one"]) { _ in
            await counter.increment()
            try await Task.sleep(for: .milliseconds(80))
            return ManualScanOutcome(checkedFiles: 1)
        }
        scanner.start(onlyOnPower: false, candidateFiles: ["/tmp/two"]) { _ in
            await counter.increment()
            return ManualScanOutcome(checkedFiles: 1)
        }

        XCTAssertTrue(scanner.isScanning)
        XCTAssertEqual(scanner.currentFile, "Indexing files…")
        XCTAssertEqual(scanner.totalFiles, 0)
        await waitUntil { scanner.hasCompletedScan }
        let invocationCount = await counter.value
        XCTAssertEqual(invocationCount, 1)
        XCTAssertEqual(scanner.totalFiles, 1)
    }

    func test_cancelKeepsScannerBusyUntilInFlightWorkReturns() async {
        let scanner = DeepScanner()
        scanner.start(onlyOnPower: false, candidateFiles: ["/tmp/one"]) { _ in
            try await Task.sleep(for: .milliseconds(150))
            return ManualScanOutcome(checkedFiles: 1)
        }

        await Task.yield()
        scanner.cancel()
        XCTAssertTrue(scanner.isScanning)
        XCTAssertTrue(scanner.isCancelling)

        await waitUntil { !scanner.isScanning }
        XCTAssertFalse(scanner.isCancelling)
        XCTAssertFalse(scanner.hasCompletedScan)
    }

    func test_scanStoresRuleScopedVerdictAndHonorsBehavioralIgnore() async {
        let scanner = DeepScanner()
        let ignoredPath = "/tmp/ignored"
        let ignoredBehavior = YARAMatch(
            ruleName: "macos_ptrace_antidebug",
            tags: [],
            filePath: ignoredPath,
            metadata: ["severity": "medium"]
        )
        let concrete = YARAMatch(
            ruleName: "osx_known_malware_family",
            tags: ["malware"],
            filePath: ignoredPath,
            metadata: ["severity": "high"]
        )

        scanner.start(
            onlyOnPower: false,
            ignoredPaths: [ignoredPath],
            candidateFiles: [ignoredPath]
        ) { _ in ManualScanOutcome(matches: [ignoredBehavior, concrete], checkedFiles: 1) }

        await waitUntil { scanner.hasCompletedScan }
        XCTAssertEqual(scanner.resultVerdicts[DeepScanner.matchKey(for: ignoredBehavior)], .suspicious)
        XCTAssertEqual(scanner.resultVerdicts[DeepScanner.matchKey(for: concrete)], .threat)
        XCTAssertEqual(scanner.threatsFound, 1)
    }

    func test_scanPersistsOneIncidentWithBothActionableFiles() async throws {
        let engine = SecurityEngine()
        let snapshot = IncidentStoreSnapshot(incidents: [], dismissalTombstones: [], expectedCooldowns: [:])
        try engine.installPrivilegedIncidentStore(
            payload: JSONEncoder().encode(snapshot),
            persistence: { _, _, _ in },
            authorizer: { _, _ in .approved(IncidentActionApproval(authorizationExternalForm: nil)) },
            removeLegacyState: false
        )
        let paths = ["/private/tmp/nick-fixture-a", "/private/tmp/nick-fixture-b"]
        engine.deepScanner.start(onlyOnPower: false, candidateFiles: paths) { path in
            ManualScanOutcome(matches: [YARAMatch(ruleName: "fixture_family", tags: [], filePath: path,
                       metadata: ["class": "signature", "severity": "high"])], checkedFiles: 1)
        }
        await waitUntil { engine.deepScanner.hasCompletedScan }
        XCTAssertEqual(engine.alerts.count, 1)
        XCTAssertEqual(Set(engine.alerts.flatMap(\.contributingSignals).compactMap { $0.fileInfo?.path }),
                       Set(paths))
    }

    func test_candidateDecisionDefersContentChecksToWorkers() {
        XCTAssertEqual(DeepScanner.candidateDecision(path: "/Applications/A.app/Contents/MacOS/A", scanRoot: "/Applications", isExecutable: true), .scan)
        XCTAssertEqual(DeepScanner.candidateDecision(path: "/Users/a/Library/Application Support/x/blob", scanRoot: "/Users/a/Library/Application Support", isExecutable: false), .checkContent)
        XCTAssertEqual(DeepScanner.candidateDecision(path: "/Users/a/Downloads/photo.jpg", scanRoot: "/Users/a/Downloads", isExecutable: false), .skip)
        XCTAssertEqual(DeepScanner.candidateDecision(path: "/Library/LaunchAgents/com.x.plist", scanRoot: "/Library/LaunchAgents", isExecutable: false), .scan)
    }

    func test_candidateQueueDrainsInOrderThenFinishes() {
        let queue = CandidateQueue()
        if case .empty = queue.pop() {} else { XCTFail("New queue should be empty") }
        queue.push(.init(path: "/a", needsContentCheck: false))
        queue.push(.init(path: "/b", needsContentCheck: true))
        queue.setLocation("/Applications")
        queue.finish()
        XCTAssertEqual(queue.snapshot().discovered, 2)
        XCTAssertEqual(queue.snapshot().location, "/Applications")
        guard case .item(let first) = queue.pop(), case .item(let second) = queue.pop() else {
            return XCTFail("Expected two items")
        }
        XCTAssertEqual(first.path, "/a")
        XCTAssertTrue(second.needsContentCheck)
        if case .finished = queue.pop() {} else { XCTFail("Drained, finished queue should report finished") }
    }

    func test_scanReportsDiscoveredCountAndFinishesIndexing() async {
        let scanner = DeepScanner()
        scanner.start(onlyOnPower: false, candidateFiles: ["/tmp/one", "/tmp/two", "/tmp/three"]) { _ in ManualScanOutcome(checkedFiles: 1) }
        XCTAssertTrue(scanner.isIndexing)
        await waitUntil { scanner.hasCompletedScan }
        XCTAssertFalse(scanner.isIndexing)
        XCTAssertEqual(scanner.totalFiles, 3)
        XCTAssertEqual(scanner.scannedFiles, 3)
    }

    func testPartialAndFailedCandidatesDoNotBecomeFullyChecked() async {
        let scanner = DeepScanner()
        scanner.start(onlyOnPower: false, candidateFiles: ["/tmp/full", "/tmp/partial", "/tmp/unreadable"]) { path in
            if path.hasSuffix("/unreadable") { throw YARAError.fileNotReadable(path: path) }
            if path.hasSuffix("/partial") {
                let match = YARAMatch(ruleName: "fixture", tags: [], filePath: path,
                                      metadata: ["class": "signature", "severity": "high"])
                return ManualScanOutcome(matches: [match], partiallyCheckedFiles: 1)
            }
            return ManualScanOutcome(checkedFiles: 1)
        }
        await waitUntil { scanner.hasCompletedScan }
        XCTAssertEqual(scanner.scannedFiles, 1)
        XCTAssertEqual(scanner.partiallyCheckedFiles, 1)
        XCTAssertEqual(scanner.skippedFiles, 1)
        XCTAssertEqual(scanner.threatsFound, 1)
    }

    func test_totalTimeBudgetReportsSkippedCandidates() async {
        let scanner = DeepScanner()
        let candidates = (0..<100).map { "/private/tmp/budget-\($0)" }
        scanner.start(
            onlyOnPower: false,
            timeBudget: 0.05,
            candidateFiles: candidates
        ) { _ in
            try await Task.sleep(for: .milliseconds(150))
            return ManualScanOutcome(checkedFiles: 1)
        }
        while scanner.isScanning { try? await Task.sleep(for: .milliseconds(20)) }
        XCTAssertTrue(scanner.timeBudgetExceeded)
        XCTAssertGreaterThan(scanner.skippedFiles, 0)
        XCTAssertLessThan(scanner.scannedFiles, scanner.totalFiles)
    }

    private func waitUntil(
        timeout: Duration = .seconds(2),
        condition: @escaping @MainActor () -> Bool
    ) async {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: timeout)
        while !condition(), clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTAssertTrue(condition(), "Timed out waiting for scanner state")
    }
}
