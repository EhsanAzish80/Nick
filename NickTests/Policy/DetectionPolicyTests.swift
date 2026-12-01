// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

/// Policies shared by the app and the Endpoint Security extension.
final class DetectionPolicyTests: XCTestCase {
    func testQuarantineProvenanceUsesOnlyScriptOperand() {
        let media = "/Users/test/Downloads/movie.mp4"
        XCTAssertNil(ExecutionTrustPolicy.scriptOperand(executablePath: "/bin/zsh", arguments: ["zsh", "-c", "python3 - movie", media]))
        XCTAssertNil(ExecutionTrustPolicy.scriptOperand(executablePath: "/usr/bin/python3", arguments: ["python3", "-", media]))
        XCTAssertNil(ExecutionTrustPolicy.scriptOperand(executablePath: "/usr/bin/python3", arguments: ["python3", "-c", "print(1)", media]))
        XCTAssertEqual(ExecutionTrustPolicy.scriptOperand(executablePath: "/usr/bin/python3", arguments: ["python3", "/tmp/read.py", media]), "/tmp/read.py")
        XCTAssertEqual(ExecutionTrustPolicy.scriptOperand(executablePath: "/bin/sh", arguments: ["sh", "--", "/tmp/payload", media]), "/tmp/payload")
        XCTAssertNil(ExecutionTrustPolicy.scriptOperand(executablePath: "/usr/bin/xcrun", arguments: ["xcrun", media]))
        XCTAssertEqual(ExecutionTrustPolicy.scriptOperand(executablePath: "/bin/sh", arguments: ["sh", "/tmp/disguised.mp4"]), "/tmp/disguised.mp4")
    }


    // MARK: - YARAVerdictPolicy

    func test_ruleClassComesFromMetadataThenLegacyList() {
        XCTAssertEqual(YARAVerdictPolicy.ruleClass(ruleName: "x", metadata: ["class": "behavior"]), .behavior)
        XCTAssertEqual(YARAVerdictPolicy.ruleClass(ruleName: "x", metadata: ["class": " Signature "]), .signature)
        XCTAssertEqual(YARAVerdictPolicy.ruleClass(ruleName: "macos_reverse_shell", metadata: [:]), .behavior)
        XCTAssertEqual(YARAVerdictPolicy.ruleClass(ruleName: "osx_atomic_stealer", metadata: [:]), .signature)
    }

    func test_missingSeverityIsMediumOnEveryPath() {
        XCTAssertEqual(YARAVerdictPolicy.severity(metadata: [:], tags: []), .medium)
        XCTAssertEqual(YARAVerdictPolicy.severity(metadata: [:], tags: ["CRITICAL"]), .critical)
        XCTAssertEqual(YARAVerdictPolicy.severity(metadata: ["severity": "low"], tags: ["critical"]), .low)
    }

    func test_contextFreeThreatRequiresSignatureOrCriticalBehavior() {
        XCTAssertTrue(YARAVerdictPolicy.isContextFreeThreat(
            ruleName: "fam", metadata: ["class": "signature", "severity": "HIGH"], tags: []))
        XCTAssertFalse(YARAVerdictPolicy.isContextFreeThreat(
            ruleName: "fam", metadata: ["class": "signature", "severity": "MEDIUM"], tags: []))
        XCTAssertFalse(YARAVerdictPolicy.isContextFreeThreat(
            ruleName: "macos_launch_constraints_bypass", metadata: ["severity": "HIGH"], tags: []))
        XCTAssertTrue(YARAVerdictPolicy.isContextFreeThreat(
            ruleName: "b", metadata: ["class": "behavior", "severity": "CRITICAL"], tags: []))
        // Missing severity no longer means HIGH in the extension.
        XCTAssertFalse(YARAVerdictPolicy.isContextFreeThreat(
            ruleName: "fam", metadata: ["class": "signature"], tags: []))
    }

    // MARK: - ExecutionTrustPolicy

    func test_adhocSignatureIsNotATrustedSigner() {
        let valid = ExecutionTrustPolicy.csValid
        let adhoc = ExecutionTrustPolicy.csAdhoc
        XCTAssertFalse(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: valid | adhoc, isPlatformBinary: false, teamID: nil))
        XCTAssertFalse(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: valid | adhoc, isPlatformBinary: false, teamID: "ABCDE12345"))
        XCTAssertFalse(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: valid, isPlatformBinary: false, teamID: ""))
        XCTAssertFalse(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: 0, isPlatformBinary: true, teamID: nil))
        XCTAssertFalse(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: valid, isPlatformBinary: false, teamID: "ABCDE12345"))
        XCTAssertTrue(ExecutionTrustPolicy.hasTrustedSigner(codesigningFlags: valid, isPlatformBinary: true, teamID: nil))
    }

    func test_validatedDeveloperIDRansomwareSignalIsAlertOnly() {
        XCTAssertFalse(RansomwareTerminationPolicy.shouldTerminate(
            isBlockRecommendation: true,
            developerIDValidated: true
        ))
        XCTAssertTrue(RansomwareTerminationPolicy.shouldTerminate(
            isBlockRecommendation: true,
            developerIDValidated: false
        ), "A self-signed actor with a copied Team ID must not gain the exemption")
    }

    func test_validatedChromeDownloadTemporaryDestinationIsIgnored() {
        XCTAssertTrue(BrowserDownloadRenamePolicy.shouldIgnoreDestination(
            destination: "/private/var/folders/a/file.crdownload",
            developerIDValidated: true,
            teamID: "EQHXZ8M8AV",
            signingID: "com.google.Chrome.helper"
        ))
        XCTAssertFalse(BrowserDownloadRenamePolicy.shouldIgnoreDestination(
            destination: "/private/var/folders/a/file.crdownload",
            developerIDValidated: false,
            teamID: "EQHXZ8M8AV",
            signingID: "com.google.Chrome.helper"
        ))
        XCTAssertFalse(BrowserDownloadRenamePolicy.shouldIgnoreDestination(
            destination: "/Users/a/report.docx.locked",
            developerIDValidated: true,
            teamID: "EQHXZ8M8AV",
            signingID: "com.google.Chrome"
        ))
    }

    func test_developmentBuildUnderRepositoryIsAlertOnly() {
        let root = "/Users/a/Projects/App"
        XCTAssertTrue(DevelopmentBuildRansomwarePolicy.isAlertOnly(
            processPath: "/opt/homebrew/Cellar/cmake/4.2.0/bin/cmake",
            destination: root + "/.build/CMakeFiles/x.make",
            repositoryRoot: root,
            actorValidated: false
        ))
        XCTAssertFalse(RansomwareTerminationPolicy.shouldTerminate(
            isBlockRecommendation: true,
            developerIDValidated: false,
            isApprovedDevelopmentBuild: true
        ))
        XCTAssertFalse(DevelopmentBuildRansomwarePolicy.isAlertOnly(
            processPath: "/tmp/unknown",
            destination: root + "/.build/x.locked",
            repositoryRoot: root,
            actorValidated: false
        ))
        XCTAssertFalse(DevelopmentBuildRansomwarePolicy.isAlertOnly(
            processPath: "/Users/a/x/make",
            destination: root + "/Sources/report.locked",
            repositoryRoot: root,
            actorValidated: false
        ), "A renamed unvalidated actor must still be terminated for a non-build extension")
        XCTAssertTrue(RansomwareTerminationPolicy.shouldTerminate(
            isBlockRecommendation: true,
            developerIDValidated: false,
            isApprovedDevelopmentBuild: DevelopmentBuildRansomwarePolicy.isAlertOnly(
                processPath: "/Users/a/x/make",
                destination: root + "/Sources/report.locked",
                repositoryRoot: root,
                actorValidated: false
            )
        ))
        XCTAssertTrue(DevelopmentBuildRansomwarePolicy.isAlertOnly(
            processPath: "/Applications/Xcode.app/Contents/Developer/usr/bin/swiftc",
            destination: root + "/.build/module.o",
            repositoryRoot: root,
            actorValidated: true
        ))
    }

    func test_pidReuseCannotAuthoriseProcessTermination() {
        let reviewed = ProcessInstanceIdentity(pid: 42, startSeconds: 100, startMicroseconds: 1)
        let reused = ProcessInstanceIdentity(pid: 42, startSeconds: 101, startMicroseconds: 1)
        XCTAssertTrue(RansomwareTerminationPolicy.maySignalKill(expected: reviewed, current: reviewed))
        XCTAssertFalse(RansomwareTerminationPolicy.maySignalKill(expected: reviewed, current: reused))
        XCTAssertFalse(RansomwareTerminationPolicy.maySignalKill(expected: nil, current: reviewed))
    }

    func test_highRiskLocationsCoverStagingAndPersistence() {
        let risky = [
            "/Users/a/Library/Application Support/x/agent",
            "/Users/a/Library/LaunchAgents/com.x.plist",
            "/Users/Shared/.cache/run",
            "/Users/a/.local/bin/tool",
            "/Library/Application Support/x/helper",
            "/private/tmp/x",
            "/Users/a/Downloads/tool",
            "/Applications/Some.app/Contents/MacOS/.hidden/payload",
        ]
        for path in risky { XCTAssertTrue(ExecutionTrustPolicy.isHighRiskLocation(path), path) }

        let ordinary = [
            "/Applications/Safari.app/Contents/MacOS/Safari",
            "/Users/a/Projects/App/build/App",
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
            "/usr/bin/ssh",
        ]
        for path in ordinary { XCTAssertFalse(ExecutionTrustPolicy.isHighRiskLocation(path), path) }
    }

    func test_execScanDecision() {
        // Ad-hoc binary in /Applications: scanned (previously skipped as "signed").
        XCTAssertTrue(ExecutionTrustPolicy.shouldScanOnExec(
            path: "/Applications/Fake.app/Contents/MacOS/Fake", hasTrustedSigner: false))
        // Developer ID binary in Application Support: scanned.
        XCTAssertTrue(ExecutionTrustPolicy.shouldScanOnExec(
            path: "/Users/a/Library/Application Support/x/agent", hasTrustedSigner: true))
        // Developer ID app in /Applications: skipped.
        XCTAssertFalse(ExecutionTrustPolicy.shouldScanOnExec(
            path: "/Applications/Real.app/Contents/MacOS/Real", hasTrustedSigner: true))
        // The kernel signature evidence controls execution scanning.
        XCTAssertTrue(ExecutionTrustPolicy.shouldScanOnExec(path: "/usr/bin/true", hasTrustedSigner: false))
        XCTAssertFalse(ExecutionTrustPolicy.shouldScanOnExec(path: "/usr/bin/true", hasTrustedSigner: true))
    }

    // MARK: - ScanCandidatePolicy

    func test_headerSniffing() {
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data([0xCF, 0xFA, 0xED, 0xFE, 0x0C, 0, 0, 1])), .machO)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 2])), .machO)
        // Java class file: same magic, huge "architecture count".
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data([0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 0x34])), .other)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data("#!/bin/zsh\n".utf8)), .script)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data("xar!\u{0}\u{1c}".utf8)), .installerArchive)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data("FasdUAS 1.101.10".utf8)), .compiledAppleScript)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data([0x50, 0x4B, 0x03, 0x04])), .archive)
        XCTAssertEqual(ScanCandidatePolicy.kind(ofHeader: Data("SQLite format 3".utf8)), .other)
        XCTAssertFalse(ScanCandidatePolicy.isExecutableContent(.archive))
        XCTAssertTrue(ScanCandidatePolicy.isExecutableContent(.machO))
    }

    func test_completedWriteExactSignatureCandidatesCoverWriterMatrixWithoutBroadTextScanning() {
        let size: Int64 = 68
        XCTAssertTrue(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Downloads/eicar-safari.com.txt", fileSize: size))
        XCTAssertTrue(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Desktop/eicar-finder", fileSize: size))
        XCTAssertTrue(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/eicar-mail.txt",
            fileSize: size))

        XCTAssertFalse(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Documents/ordinary.txt", fileSize: size))
        XCTAssertFalse(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Downloads/eicar-safari.com.txt.download", fileSize: size))
        XCTAssertFalse(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Downloads/empty.txt", fileSize: 0))
        XCTAssertFalse(ScanCandidatePolicy.shouldCheckExactSignatureAfterCompletedWrite(
            path: "/Users/test/Downloads/oversized.txt",
            fileSize: ScanCandidatePolicy.completedWriteSignatureSizeLimit + 1))
        XCTAssertEqual(
            ScanCandidatePolicy.completedWriteExactSignatureDecision(
                path: "/Users/test/Downloads/oversized.txt",
                fileSize: ScanCandidatePolicy.completedWriteSignatureSizeLimit + 1
            ),
            .skip(.overSizeLimit)
        )
    }

    func test_completedWriteSignatureIdentityKeyDedupesByInodeAndModificationTime() {
        let first = ScanCandidatePolicy.completedWriteSignatureIdentityKey(
            device: 1, inode: 42, size: 68,
            modificationSeconds: 100, modificationNanoseconds: 200)
        let same = ScanCandidatePolicy.completedWriteSignatureIdentityKey(
            device: 1, inode: 42, size: 68,
            modificationSeconds: 100, modificationNanoseconds: 200)
        let rewritten = ScanCandidatePolicy.completedWriteSignatureIdentityKey(
            device: 1, inode: 42, size: 68,
            modificationSeconds: 101, modificationNanoseconds: 0)
        XCTAssertEqual(first, same)
        XCTAssertNotEqual(first, rewritten)
    }

    // MARK: - RansomwareRenamePolicy

    func test_introducedExtensionIgnoresRoutineRenames() {
        XCTAssertEqual(RansomwareRenamePolicy.introducedExtension(
            source: "/Users/a/Documents/report.docx", destination: "/Users/a/Documents/report.docx.k7x2q"), "k7x2q")
        XCTAssertEqual(RansomwareRenamePolicy.introducedExtension(
            source: "/Users/a/Documents/report.docx", destination: "/Users/a/Documents/report.turtle"), "turtle")

        let routine: [(String, String)] = [
            ("/a/config.json.tmp", "/a/config.json"),
            ("/a/archive.tar.zst.tmp", "/a/archive.tar.zst"),
            ("/a/file.crdownload", "/a/file.dmg"),
            ("/a/photo.heic", "/a/photo.jpg"),
            ("/a/.index.lock", "/a/.index"),
            ("/a/doc.pages", "/a/doc.sb-4c1a-abc"),
            ("/a/notes.txt", "/a/notes.txt"),
            ("/a/report.docx", "/a/report.docx.bak"),
            ("/a/item.cache", "/a/item.cache.processing"),
            (
                "/Users/test/Projects/DimensionForge/Prototypes/Boolean/.build-manifold/release/CMakeFiles/CMakeScratch/TryCompile-test/CMakeFiles/cmTC.dir/build",
                "/Users/test/Projects/DimensionForge/Prototypes/Boolean/.build-manifold/release/CMakeFiles/CMakeScratch/TryCompile-test/CMakeFiles/cmTC.dir/build.make"
            ),
            (
                "/Users/test/Projects/DimensionForge/Prototypes/Boolean/.build-manifold/release/CMakeFiles/ContinuousStart.dir/progress",
                "/Users/test/Projects/DimensionForge/Prototypes/Boolean/.build-manifold/release/CMakeFiles/ContinuousStart.dir/progress.make"
            ),
        ]
        for (source, destination) in routine {
            XCTAssertNil(RansomwareRenamePolicy.introducedExtension(source: source, destination: destination), destination)
        }
    }
}
