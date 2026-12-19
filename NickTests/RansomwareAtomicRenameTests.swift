import XCTest
import Darwin
@testable import Nick

final class RansomwareAtomicRenameTests: XCTestCase {
    private let clangPath = "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"
    private let cmakeTarget = "/Users/test/project/build/ggml/src/CMakeFiles/ggml-base.dir/"

    private func matchesClangDependency(
        _ source: String, _ destination: String, validPlatform: Bool = true,
        signingID: String? = "com.apple.clang", teamID: String? = "59GAB85EFG", processPath: String? = nil
    ) -> Bool {
        RansomwareRenamePolicy.isClangDependencyFinalization(isValidPlatformBinary: validPlatform,
            signingID: signingID, teamID: teamID, processPath: processPath ?? clangPath,
            source: source, destination: destination)
    }

    func testClangDependencyFinalizationsDoNotRaiseRenameBurst() {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let scope = BehaviorTracker.RenameBurstScope(
            lineage: "build", destinationDirectory: String(cmakeTarget.dropLast())
        )
        let now = Date()
        for index in 0..<RansomwareDetector.extensionBurstThreshold {
            let pid = Int32(100 + index)
            let source = cmakeTarget + "unit\(index).cpp.o-42e27dd3.d.tmp"
            let destination = cmakeTarget + "unit\(index).cpp.o.d"
            tracker.recordCreate(
                pid: pid, processGroupID: 50, processPath: clangPath, path: source, at: now, pidVersion: 11
            )
            let atRename = now.addingTimeInterval(1)
            let atWorker = now.addingTimeInterval(15)
            // This is the identity supplied by Endpoint Security on the Mac Studio.
            let creationEvidence = matchesClangDependency(source, destination, teamID: nil)
                && tracker.hasRecentCreationByProcessInstance(path: source, pid: pid, pidVersion: 11, at: atRename)
            XCTAssertTrue(creationEvidence)
            tracker.cleanupExited(pid: pid)
            XCTAssertFalse(tracker.hasRecentCreationByProcessInstance(path: source, pid: pid, pidVersion: 11, at: atRename))
            tracker.recordRename(pid: pid, processGroupID: 50, processPath: clangPath,
                source: source, destination: destination, burstScope: scope, at: atWorker,
                hasClangDependencyCreationEvidence: creationEvidence)
            XCTAssertNil(detector.evaluateRename(pid: pid, processPath: clangPath,
                source: source, destination: destination, burstScope: scope, actorIsPlatformBinary: true))
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: -1, burstScope: scope))
    }

    func testClangDependencyClassificationRequiresExactCompilerIdentityAndNameShape() {
        let source = cmakeTarget + "gguf.cpp.o-42e27dd3.d.tmp"
        let destination = cmakeTarget + "gguf.cpp.o.d"
        XCTAssertTrue(matchesClangDependency(source, destination))
        XCTAssertTrue(matchesClangDependency(source, destination, teamID: nil))
        XCTAssertFalse(matchesClangDependency(source, destination, validPlatform: false, teamID: nil))
        XCTAssertFalse(matchesClangDependency(source, destination, signingID: "com.apple.ditto", teamID: nil))
        XCTAssertFalse(matchesClangDependency(source, destination, signingID: nil, teamID: nil))
        XCTAssertFalse(matchesClangDependency(source, destination, teamID: "OTHERTEAM"))
        XCTAssertFalse(matchesClangDependency(source, destination, teamID: ""))
        XCTAssertFalse(matchesClangDependency(source, destination, teamID: nil, processPath: "/usr/bin/clang"))
        for (src, dst) in [
            (source, cmakeTarget + "other.cpp.o.d"),
            (source, cmakeTarget + "subdirectory/gguf.cpp.o.d"),
            (source, destination + ".locked"),
            (source.replacingOccurrences(of: "42e27dd3", with: "42e27dd"), destination),
            (source.replacingOccurrences(of: "42e27dd3", with: "42e27gg3"), destination),
            (source.replacingOccurrences(of: "CMakeFiles", with: "outputs"),
                destination.replacingOccurrences(of: "CMakeFiles", with: "outputs")),
            (source.replacingOccurrences(of: "gguf.cpp", with: "report.pdf"),
                destination.replacingOccurrences(of: "gguf.cpp", with: "report.pdf"))
        ] {
            XCTAssertFalse(matchesClangDependency(src, dst), "\(src) → \(dst)")
        }
    }

    func testClangDependencyShapeNeedsRecentRegularCreateAndPreservesEncryptedReplacementEvidence() {
        let now = Date()
        for (creator, version, createTime, isRegular, replacement, expected) in [
            (nil as Int32?, Int32(11), now, true, false, "d"),
            (41, 11, now, true, false, "d"),
            (42, 12, now, true, false, "d"),
            (42, 11, now.addingTimeInterval(-11), true, false, "d"),
            (42, 11, now.addingTimeInterval(2), true, false, "d"),
            (42, 11, now, false, false, "d"),
            (42, 11, now, true, true, "encrypted replacement")
        ] {
            let tracker = BehaviorTracker()
            let source = cmakeTarget + "gguf.cpp.o-42e27dd3.d.tmp"
            let destination = cmakeTarget + "gguf.cpp.o.d"
            if let creator {
                tracker.recordCreate(pid: creator, processGroupID: 50, processPath: clangPath,
                    path: source, at: createTime, pidVersion: version)
            }
            let atRename = now.addingTimeInterval(1)
            let creationEvidence = isRegular && matchesClangDependency(source, destination, teamID: nil)
                && tracker.hasRecentCreationByProcessInstance(path: source, pid: 42, pidVersion: 11, at: atRename)
            let evidence = BehaviorTracker.RenameReplacementEvidence(
                sourceIsHighEntropyWithoutKnownMagic: replacement, destinationExisted: true,
                destinationWasHighEntropyWithoutKnownMagic: false
            )
            tracker.recordRename(pid: 42, processGroupID: 50, processPath: clangPath,
                source: source, destination: destination, at: atRename,
                replacementEvidence: evidence,
                hasClangDependencyCreationEvidence: creationEvidence)
            XCTAssertEqual(tracker.extensionChangeBurst(pid: 42)?.newExtension, expected)
        }
    }

    func testCompilerTransactionReferenceSeparatesIdentityCreationAndReplacementEvidence() throws {
        let now = Date()
        let source = cmakeTarget + "unit.cpp.o-42e27dd3.d.tmp"
        let destination = cmakeTarget + "unit.cpp.o.d"
        // Each value is an input fact; this does not run Security framework validation.
        let cases: [(id: String, platform: Bool, signing: String?, team: String?, path: String,
                     creator: Int32?, version: Int32, age: TimeInterval, regular: Bool,
                     encrypted: Bool, expected: String?)] = [
            ("verified-team", true, "com.apple.clang", "59GAB85EFG", clangPath, 42, 11, 1, true, false, nil),
            ("kernel-team-absent", true, "com.apple.clang", nil, clangPath, 42, 11, 1, true, false, nil),
            ("not-platform", false, "com.apple.clang", nil, clangPath, 42, 11, 1, true, false, "d"),
            ("missing-signer", true, nil, nil, clangPath, 42, 11, 1, true, false, "d"),
            ("wrong-signer", true, "com.apple.ditto", nil, clangPath, 42, 11, 1, true, false, "d"),
            ("wrong-team", true, "com.apple.clang", "OTHERTEAM", clangPath, 42, 11, 1, true, false, "d"),
            ("empty-team", true, "com.apple.clang", "", clangPath, 42, 11, 1, true, false, "d"),
            ("other-compiler-path", true, "com.apple.clang", nil, "/usr/bin/clang", 42, 11, 1, true, false, "d"),
            ("no-create", true, "com.apple.clang", nil, clangPath, nil, 11, 1, true, false, "d"),
            ("other-creator", true, "com.apple.clang", nil, clangPath, 43, 11, 1, true, false, "d"),
            ("reused-pid", true, "com.apple.clang", nil, clangPath, 42, 12, 1, true, false, "d"),
            ("exact-create-expiry", true, "com.apple.clang", nil, clangPath, 42, 11, 10, true, false, nil),
            ("expired-create", true, "com.apple.clang", nil, clangPath, 42, 11, 10.001, true, false, "d"),
            ("future-create", true, "com.apple.clang", nil, clangPath, 42, 11, -1, true, false, "d"),
            ("not-regular", true, "com.apple.clang", nil, clangPath, 42, 11, 1, false, false, "d"),
            ("encrypted-overwrite", true, "com.apple.clang", nil, clangPath, 42, 11, 1, true, true, "encrypted replacement")
        ]
        var rows: [[String: Any]] = []
        for row in cases {
            let tracker = BehaviorTracker()
            if let creator = row.creator {
                tracker.recordCreate(pid: creator, processGroupID: 50, processPath: row.path,
                    path: source, at: now.addingTimeInterval(-row.age), pidVersion: row.version)
            }
            let shape = matchesClangDependency(source, destination, validPlatform: row.platform,
                signingID: row.signing, teamID: row.team, processPath: row.path)
            let created = tracker.hasRecentCreationByProcessInstance(path: source, pid: 42, pidVersion: 11, at: now)
            let proof = row.regular && shape && created
            tracker.recordRename(pid: 42, processGroupID: 50, processPath: row.path,
                source: source, destination: destination, at: now,
                replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: row.encrypted,
                    destinationExisted: true, destinationWasHighEntropyWithoutKnownMagic: false),
                hasClangDependencyCreationEvidence: proof)
            let actual = tracker.extensionChangeBurst(pid: 42)?.newExtension
            XCTAssertEqual(actual, row.expected, row.id)
            rows.append(["id": row.id, "identityAndShape": shape, "exactCreate": created,
                         "regular": row.regular, "transactionEvidence": proof,
                         "encryptedReplacement": row.encrypted,
                         "classification": actual ?? "routine",
                         "nativeIdentityValidation": false, "installedPrevention": false])
        }
        XCTAssertEqual(Set(rows.compactMap { $0["id"] as? String }).count, 16)
        let attachment = XCTAttachment(data: try JSONSerialization.data(withJSONObject: rows, options: [.sortedKeys]),
                                       uniformTypeIdentifier: "public.json")
        attachment.name = "CompilerTransactionReference"
        attachment.lifetime = .keepAlways
        add(attachment)
    }

    func testRoutineCompilerStreamDoesNotDiluteSubsequentUnmatchedRenameBurst() {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        let scope = BehaviorTracker.RenameBurstScope(lineage: "compiler-fixture",
            destinationDirectory: String(cmakeTarget.dropLast()))
        for index in 0..<40 {
            let source = cmakeTarget + "routine\(index).cpp.o-42e27dd3.d.tmp"
            let destination = cmakeTarget + "routine\(index).cpp.o.d"
            tracker.recordCreate(pid: 42, processGroupID: 50, processPath: clangPath,
                path: source, at: now, pidVersion: 11)
            let proof = matchesClangDependency(source, destination, teamID: nil)
                && tracker.hasRecentCreationByProcessInstance(path: source, pid: 42, pidVersion: 11, at: now)
            XCTAssertTrue(proof)
            tracker.recordRename(pid: 42, processGroupID: 50, processPath: clangPath,
                source: source, destination: destination, burstScope: scope, at: now,
                hasClangDependencyCreationEvidence: proof)
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 42, burstScope: scope))
        for index in 0..<RansomwareDetector.extensionBurstThreshold {
            let source = cmakeTarget + "unmatched\(index).cpp.o-42e27dd3.d.tmp"
            let destination = cmakeTarget + "unmatched\(index).cpp.o.d"
            // No matching CREATE: a familiar compiler-shaped name is insufficient.
            XCTAssertFalse(tracker.hasRecentCreationByProcessInstance(path: source, pid: 42, pidVersion: 11, at: now))
            tracker.recordRename(pid: 42, processGroupID: 50, processPath: clangPath,
                source: source, destination: destination, burstScope: scope, at: now,
                hasClangDependencyCreationEvidence: false)
        }
        let burst = tracker.extensionChangeBurst(pid: 42, burstScope: scope)
        XCTAssertEqual(burst?.fileCount, RansomwareDetector.extensionBurstThreshold)
        XCTAssertEqual(burst?.newExtension, "d")
        XCTAssertNotNil(detector.evaluateRename(pid: 42, processPath: clangPath,
            source: cmakeTarget + "unmatched.cpp.o-42e27dd3.d.tmp", destination: cmakeTarget + "unmatched.cpp.o.d",
            burstScope: scope, actorIsPlatformBinary: true, actorHasTrustedSigner: true))
    }

    func testCompilerShapedEncryptedReplacementBurstStillProducesRansomwareEvidence() {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        let scope = BehaviorTracker.RenameBurstScope(lineage: "encrypted-compiler-fixture",
            destinationDirectory: String(cmakeTarget.dropLast()))
        for index in 0..<RansomwareDetector.extensionBurstThreshold {
            let source = cmakeTarget + "encrypted\(index).cpp.o-42e27dd3.d.tmp"
            let destination = cmakeTarget + "encrypted\(index).cpp.o.d"
            tracker.recordCreate(pid: 42, processGroupID: 50, processPath: clangPath,
                path: source, at: now, pidVersion: 11)
            let proof = matchesClangDependency(source, destination, teamID: nil)
                && tracker.hasRecentCreationByProcessInstance(path: source, pid: 42, pidVersion: 11, at: now)
            XCTAssertTrue(proof)
            tracker.recordRename(pid: 42, processGroupID: 50, processPath: clangPath,
                source: source, destination: destination, burstScope: scope, at: now,
                replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: true,
                    destinationExisted: true, destinationWasHighEntropyWithoutKnownMagic: false),
                hasClangDependencyCreationEvidence: proof)
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 42, burstScope: scope)?.newExtension, "encrypted replacement")
        let alert = detector.evaluateRename(pid: 42, processPath: clangPath,
            source: cmakeTarget + "encrypted.cpp.o-42e27dd3.d.tmp", destination: cmakeTarget + "encrypted.cpp.o.d",
            burstScope: scope, actorIsPlatformBinary: true, actorHasTrustedSigner: true)
        XCTAssertTrue(alert?.indicators.contains(where: { $0.contains("Encrypted replacement burst") }) == true)
        XCTAssertEqual(alert?.automaticBlockAllowed, false, "Existing trusted-actor response policy is unchanged")
    }

    func testGradleClassRollbackDoesNotIntroduceAClassExtension() {
        let build = "/Users/test/project/android/app/build/"
        let cases = [
            ("compileDebugJavaWithJavac", "intermediates/javac/debug/compileDebugJavaWithJavac/classes/example/MainActivity$1.class"),
            ("compileJava", "classes/java/main/example/MainActivity$1.class"),
            ("compileTestJava", "classes/java/test/example/MainActivity$1.class")
        ]
        for (task, output) in cases {
            let source = build + "tmp/\(task)/compileTransaction/stash-dir/MainActivity$1.class.uniqueId7"
            XCTAssertNil(RansomwareRenamePolicy.introducedExtension(source: source, destination: build + output), task)
        }
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        for index in 0..<16 {
            let name = "Model\(index).class"
            let source = build + "tmp/compileJava/compileTransaction/stash-dir/\(name).uniqueId\(index)"
            let destination = build + "classes/java/main/example/" + name
            tracker.recordRename(pid: 42, processGroupID: 42, processPath: "/unvalidated/java",
                source: source, destination: destination)
            XCTAssertNil(detector.evaluateRename(pid: 42, processPath: "/unvalidated/java",
                source: source, destination: destination, actorIsPlatformBinary: false))
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 42))
    }

    func testGradleRollbackShapeDoesNotExemptUnrelatedRenamesOrEncryptedReplacements() {
        let build = "/Users/test/project/build/"
        let source = build + "tmp/compileDebugJavaWithJavac/compileTransaction/stash-dir/Model.class.uniqueId7"
        let destination = build + "intermediates/javac/debug/compileDebugJavaWithJavac/classes/example/Model.class"
        for (src, dst) in [
            (source, destination.replacingOccurrences(of: "/project/", with: "/other/")),
            (source, destination.replacingOccurrences(of: "example/Model", with: "example/Other")),
            (source, destination.replacingOccurrences(of: "javac/debug/", with: "javac/release/")),
            (source.replacingOccurrences(of: "uniqueId7", with: "uniqueId"), destination),
            (source.replacingOccurrences(of: "uniqueId7", with: "uniqueIdX"), destination),
            (source.replacingOccurrences(of: "stash-dir", with: "ordinary"), destination),
            (source, "/Users/test/Documents/Model.class"),
            ("/Users/test/Documents/input.bin", destination),
            (source, destination + ".locked")
        ] {
            XCTAssertNotNil(RansomwareRenamePolicy.introducedExtension(source: src, destination: dst), "\(src) -> \(dst)")
        }
        let tracker = BehaviorTracker()
        for index in 0..<8 {
            tracker.recordRename(pid: 42, processGroupID: 42, processPath: "/unvalidated/java",
                source: source.replacingOccurrences(of: "Model.class", with: "Model\(index).class"),
                destination: destination.replacingOccurrences(of: "Model.class", with: "Model\(index).class"),
                replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: true, destinationExisted: true,
                    destinationWasHighEntropyWithoutKnownMagic: false))
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 42)?.newExtension, "encrypted replacement")
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 42)?.fileCount, 8)
    }

    func testBusyRoutineRenameWindowStillDetectsSubsequentRansomware() {
        let tracker = BehaviorTracker()
        for index in 0..<5_000 {
            tracker.recordRename(pid: 40, processGroupID: 30, processPath: "/backup",
                source: "/Volumes/Backup/archive-\(index).tar.zst.tmp",
                destination: "/Volumes/Backup/archive-\(index).tar.zst")
            XCTAssertNil(tracker.extensionChangeBurst(pid: 40))
        }
        for index in 0..<8 {
            tracker.recordRename(pid: 40, processGroupID: 30, processPath: "/backup",
                source: "/Volumes/Backup/document-\(index).pdf",
                destination: "/Volumes/Backup/document-\(index).pdf.locked")
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 40)?.fileCount, 8)
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 40)?.newExtension, "locked")
    }

    func testPrefixReaderRejectsFIFOWithoutWaitingForWriter() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }
        let fifo = root.appendingPathComponent("pipe").path
        XCTAssertEqual(mkfifo(fifo, 0o600), 0)
        let start = Date()
        XCTAssertNil(RegularFilePrefixReader.read(path: fifo, maximumBytes: 1024))
        XCTAssertEqual(ScanCandidatePolicy.kind(atPath: fifo), .other)
        XCTAssertLessThan(Date().timeIntervalSince(start), 1)
        let file = root.appendingPathComponent("regular")
        try Data("abcdef".utf8).write(to: file)
        XCTAssertEqual(RegularFilePrefixReader.read(path: file.path, maximumBytes: 3), Data("abc".utf8))
        let link = root.appendingPathComponent("link")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: file)
        XCTAssertNil(RegularFilePrefixReader.read(path: link.path, maximumBytes: 3))
        XCTAssertEqual(ScanCandidatePolicy.kind(atPath: link.path), .other)
        XCTAssertNil(RegularFilePrefixReader.read(path: root.path, maximumBytes: 3))
    }
    func test_cmakeStyleRecentCreatesRenamedToFinalAcrossEightFoldersDoNotCount() {
        let tracker = BehaviorTracker()
        let now = Date()
        for index in 0..<8 {
            let source = "/tmp/build/dir\(index)/target.cmake.tmp"
            tracker.recordCreate(pid: 40, processGroupID: 30, processPath: "/tool", path: source, at: now)
            tracker.recordRename(
                pid: 40, processGroupID: 30, processPath: "/tool", source: source,
                destination: "/tmp/build/dir\(index)/target.cmake", at: now.addingTimeInterval(1)
            )
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 40, window: 10))
    }

    func test_multiSuffixTemporaryFinalizationsDoNotCountAsRansomware() {
        let tracker = BehaviorTracker()
        let now = Date()
        for index in 0..<8 {
            let source = "/tmp/cache/archive-\(index).tar.zst.tmp"
            tracker.recordCreate(
                pid: 40, processGroupID: 30, processPath: "/tool",
                path: source, at: now
            )
            tracker.recordRename(
                pid: 40, processGroupID: 30, processPath: "/tool",
                source: source,
                destination: "/tmp/cache/archive-\(index).tar.zst",
                at: now.addingTimeInterval(1)
            )
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 40, window: 10))
    }

    func test_multiSuffixFinalizationsBySeparateHelpersDoNotCountAsRansomware() {
        let tracker = BehaviorTracker()
        let now = Date()
        let scope = BehaviorTracker.RenameBurstScope(
            lineage: "responsible:1060",
            destinationDirectory: "/tmp/cache"
        )

        for index in 0..<12 {
            tracker.recordCreate(
                pid: Int32(100 + index), processGroupID: Int32(100 + index),
                processPath: "/usr/bin/touch",
                path: "/tmp/cache/archive-\(index).tar.zst.tmp", at: now
            )
            tracker.recordRename(
                pid: Int32(200 + index), processGroupID: Int32(200 + index),
                processPath: "/bin/mv",
                source: "/tmp/cache/archive-\(index).tar.zst.tmp",
                destination: "/tmp/cache/archive-\(index).tar.zst",
                burstScope: scope, at: now.addingTimeInterval(1)
            )
        }

        XCTAssertNil(tracker.extensionChangeBurst(pid: -1, burstScope: scope, window: 10))
    }

    func test_eightPreexistingFilesRenamedToLockedCountAsBurst() {
        let tracker = BehaviorTracker()
        let now = Date()
        for index in 0..<8 {
            tracker.recordRename(
                pid: 40, processGroupID: 30, processPath: "/tool",
                source: "/tmp/d\(index)/report\(index).pdf",
                destination: "/tmp/d\(index)/report\(index).pdf.locked", at: now
            )
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 40, window: 10)?.fileCount, 8)
    }

    func test_mixedBurstCountsOnlyEightPreexistingRenames() {
        let tracker = BehaviorTracker()
        let now = Date()
        for index in 0..<5 {
            let source = "/tmp/swap\(index).tmp"
            tracker.recordCreate(pid: 41, processGroupID: 30, processPath: "/tool", path: source, at: now)
            tracker.recordRename(
                pid: 40, processGroupID: 30, processPath: "/tool", source: source,
                destination: "/tmp/final\(index).locked", at: now.addingTimeInterval(1)
            )
        }
        for index in 0..<8 {
            tracker.recordRename(
                pid: 40, processGroupID: 30, processPath: "/tool",
                source: "/tmp/report\(index).pdf",
                destination: "/tmp/report\(index).pdf.locked", at: now.addingTimeInterval(1)
            )
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 40, window: 10)?.fileCount, 8)
    }

    func test_writeThenAppendLockedExtensionCountsBeforeFiftyFiles() {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        var firstAlertAt: Int?
        for index in 0..<49 {
            let source = "/tmp/.document-\(index).tmp"
            let destination = "/tmp/document-\(index).txt.locked"
            tracker.recordCreate(
                pid: 70, processGroupID: 70, processPath: "/tmp/actor",
                path: source, at: now
            )
            tracker.recordRename(
                pid: 70, processGroupID: 70, processPath: "/tmp/actor",
                source: source, destination: destination,
                at: now.addingTimeInterval(1)
            )
            if detector.evaluateRename(
                pid: 70, processPath: "/tmp/actor", source: source,
                destination: destination, actorIsPlatformBinary: false
            ) != nil, firstAlertAt == nil {
                firstAlertAt = index + 1
            }
        }
        XCTAssertEqual(firstAlertAt, RansomwareDetector.extensionBurstThreshold)
        XCTAssertLessThan(try! XCTUnwrap(firstAlertAt), 50)
        XCTAssertGreaterThanOrEqual(
            detector.evaluateRename(
                pid: 70, processPath: "/tmp/actor",
                source: "/tmp/.another.tmp", destination: "/tmp/another.txt.locked",
                actorIsPlatformBinary: false
            )?.confidence ?? 0,
            0.8
        )
    }

    func test_systemInstallerSDKStubRequiresValidatedNewFileInSameSandbox() {
        let dir = "/Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager-SystemSoftware/E86AD992-AE76-4FE2-82BF-7564FF3AA672.activeSandbox/Root/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk/usr/lib/"
        func matches(_ root: String, src: String? = nil, name: String = "libaprutil-1.0.tbd",
                     signer: String = "com.apple.system_installd", platform: Bool = true,
                     creation: Bool = true, regular: Bool = true) -> Bool {
            AppleSyncRenamePolicy.isSDKStubFinalization(
                platform: platform, signer: signer, creation: creation, regular: regular,
                source: src ?? root + ".BC.T_fna91Z", destination: root + name)
        }
        let tracker = BehaviorTracker()
        for index in 0..<8 {
            let source = dir + ".BC.T_fna91\(index)"
            let name = "libsample-\(index).0.tbd"
            let routine = matches(dir, src: source, name: name)
            XCTAssertTrue(routine)
            tracker.recordRename(pid: 10, processGroupID: 10, processPath: "/fixture", source: source,
                                 destination: dir + name, routineFinalization: routine)
            tracker.recordRename(pid: 11, processGroupID: 11, processPath: "/fixture", source: source,
                                 destination: dir + name, routineFinalization: matches(dir, src: source, name: name, platform: false))
            tracker.recordRename(pid: 12, processGroupID: 12, processPath: "/fixture", source: source,
                                 destination: dir + name,
                                 replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: true, destinationExisted: true,
                                                            destinationWasHighEntropyWithoutKnownMagic: false),
                                 routineFinalization: routine)
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 10))
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 11)?.newExtension, "tbd")
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 12)?.newExtension, "encrypted replacement")
        XCTAssertTrue(matches(dir))
        XCTAssertFalse(matches(dir, platform: false))
        XCTAssertFalse(matches(dir, signer: "com.apple.installd"))
        XCTAssertFalse(matches(dir, creation: false))
        XCTAssertFalse(matches(dir, regular: false))
        XCTAssertFalse(matches(dir, src: dir + "document.txt"))
        XCTAssertFalse(matches(dir, src: "/tmp/.BC.T_fna91Z"))
        XCTAssertFalse(matches(dir, name: "libfoo.tbd.locked"))
        XCTAssertFalse(matches("/Users/test/Documents/"))
        XCTAssertFalse(matches(dir + "../lib/"))
        XCTAssertFalse(matches(dir.replacingOccurrences(of: "E86AD992", with: "INVALID!")))
        XCTAssertFalse(matches(dir, src: dir.replacingOccurrences(of: "E86AD992", with: "A86AD992") + ".BC.T_fna91Z"))
    }

    func test_appleMaintenanceRenamesRequirePlatformIdentityAndBothPathsInScope() {
        for (identity, root, suffix) in [
            ("com.apple.logd", "/var/db/diagnostics/Persist/", "tracev3"),
            ("com.apple.system_installd", "/Applications/Xcode.app/Contents/Resources/", "icns"),
            ("com.apple.mds_stores", "/.Spotlight-V100/Store-V2/", "db"),
            ("com.apple.mds_stores", "/System/Volumes/Data/.Spotlight-V100/Store-V2/", "db"),
            ("com.apple.bird", "/Users/example/Library/Application Support/CloudDocs/", "map"),
            ("com.apple.bird", "/Users/example/Library/Application Support/CloudDocs/", "meta"),
            ("com.apple.fileproviderd", "/Users/example/Library/Application Support/FileProvider/", "meta"),
            ("com.apple.parsec-fbf", "/Users/example/Library/Caches/com.apple.parsec-fbf/", "processing")
        ] {
            XCTAssertTrue(AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                isPlatformBinary: true, signingID: identity,
                source: root + "pending", destination: root + "file." + suffix
            ))
            XCTAssertFalse(AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                isPlatformBinary: false, signingID: identity,
                source: root + "pending", destination: root + "file." + suffix
            ))
            XCTAssertFalse(AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                isPlatformBinary: true, signingID: identity,
                source: "/Users/example/Documents/file", destination: root + "file." + suffix
            ))
        }
    }

    func testWhatsAppUpdaterOnlyExemptsValidatedInBundleModelResources() {
        let root = "/Applications/WhatsApp.app/Contents/"
        func matches(_ destination: String, valid: Bool = true) -> Bool {
            ScopedUpdaterRenamePolicy.matchesWhatsAppResourceRename(actorIsAppleDitto: true,
                updaterValidated: valid, updaterPath: root + "Frameworks/Sparkle.framework/Versions/B/Autoupdate",
                updaterTeamID: "57T9237FN3", source: root + "Resources/model.tmp", destination: destination)
        }
        XCTAssertTrue(matches(root + "Resources/model.mom"))
        XCTAssertFalse(matches(root + "Resources/model.mom", valid: false))
        XCTAssertFalse(matches("/Users/test/Documents/model.mom"))
        XCTAssertFalse(matches(root + "Resources/model.locked"))
    }

    func testBirdPythonImportMatchesOnlyTheObservedPrivateStagingPair() {
        let source = "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/276226419"
        let destination = "/Users/test/Library/Application Support/CloudDocs/session/i/f5a7f53.py"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.bird") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.cloudd"))
        XCTAssertFalse(routine(source, destination, signer: "example.bird"))
        for (src, dst) in [
            (source, destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/")),
            (source.replacingOccurrences(of: "276226419", with: "payload"), destination),
            (source.replacingOccurrences(of: "EC428E58-1A69-4DFA-A6EA-AF1072C33F5A", with: "not-a-uuid"), destination),
            (source, destination.replacingOccurrences(of: "session/i", with: "session/d")),
            (source, destination.replacingOccurrences(of: "f5a7f53", with: "script")),
            (source, destination.replacingOccurrences(of: "f5a7f53", with: "f5a7f5")),
            (source, destination + ".locked"),
            (source, "/Users/test/Documents/report.py"),
            ("/Users/test/Documents/report.txt", destination)
        ] { XCTAssertFalse(routine(src, dst), "\(src) -> \(dst)") }
    }

    func testObservedCloudDocsTransfersAreScopedToSameUserAndStagingStructure() {
        let lib = "/Users/test/Library/"
        let source = lib + "Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/244405655"
        let destination = lib + "Application Support/CloudDocs/session/i/f40351d.pcm"
        func routine(_ src: String, _ dst: String, platform: Bool = true) -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: "com.apple.bird", source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/")))
        XCTAssertFalse(routine("/Users/test/Documents/file", destination))
        XCTAssertFalse(routine(source, "/Users/test/Documents/file.pcm"))
        XCTAssertFalse(routine(source, destination + ".locked"))
        let name = "content-4285782-bi5eo-43A056B4-611F-48D4-93D5-2FB915A8E422.woff2"
        let downloadSource = lib + "Application Support/CloudDocs/session/d/" + name + "/item"
        let downloadDestination = lib + "Group Containers/group.com.apple.iCloudDrive/File Provider Storage/DownloadStage/" + name
        XCTAssertTrue(routine(downloadSource, downloadDestination))
        XCTAssertFalse(routine(downloadSource, downloadDestination + "-different"))
        XCTAssertFalse(routine(downloadSource, downloadDestination.replacingOccurrences(of: "DownloadStage", with: "Documents")))
    }

    func testPost511MaintenancePathsRequirePlatformIdentityAndPairedScope() {
        let cases: [(String, String, String)] = [
            ("com.apple.system_installd", "/Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager-SystemSoftware/5F8D1DCE-B691-4024-BECF-4728060BC515.activeSandbox/Root/System/Library/CoreServices/CoreTypes.bundle/Contents/Library/MobileDevices.bundle/Contents/Resources/.BC.T_8ny0VL", "/Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager-SystemSoftware/5F8D1DCE-B691-4024-BECF-4728060BC515.activeSandbox/Root/System/Library/CoreServices/CoreTypes.bundle/Contents/Library/MobileDevices.bundle/Contents/Resources/com.apple.ipod-touch-5-red.icns"),
            ("com.apple.bird", "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/250276388", "/Users/test/Library/Application Support/CloudDocs/session/i/f4406f1.flat"),
            ("com.apple.fileproviderd", "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/250494727", "/Users/test/Library/Mobile Documents/57T9237FN3~net~whatsapp~WhatsApp/Accounts/123456/backup/ExtChatDatabase.sqlite.enc"),
            ("com.apple.geod", "/Users/test/Library/Containers/com.apple.geod/Data/tmp/36CB068B-29C3-4D37-A300-25B6BF9855BF", "/Users/test/Library/Caches/GeoServices/RegionalResources/Localized_Poi_SAU_Icons-180.icondatapack"),
            ("com.apple.mobileassetd", "/Users/test/Library/Developer/CoreSimulator/Devices/89610D74-A885-432E-8BF1-042910CB40F0/data/private/var/MobileAsset/AssetsV2/staging/com_apple_MobileAsset_UAF_Siri_DialogAssets.a4e2f2d074e261163833250d8270a78a9483c206.auto.C7062A3F-78E6-41C6-BD37-ADCCD9C11A9A", "/Users/test/Library/Developer/CoreSimulator/Devices/89610D74-A885-432E-8BF1-042910CB40F0/data/private/var/MobileAsset/AssetsV2/com_apple_MobileAsset_UAF_Siri_DialogAssets/purpose_auto/a4e2f2d074e261163833250d8270a78a9483c206.asset"),
            ("com.apple.springboard", "/Users/test/Library/Developer/CoreSimulator/Devices/6346F9F0-4CF2-4F51-831C-98147E907AFE/data/tmp/Maps@@en_TR_4622584849121354893_17269488712151774796__sz113.3x87.7B24CV11@@.cpbitmap.U2nlO8", "/Users/test/Library/Developer/CoreSimulator/Devices/6346F9F0-4CF2-4F51-831C-98147E907AFE/data/Library/Caches/MappedImageCache/com.apple.springboard-LegibilityCache_en_TR_DefaultCache/Maps@@en_TR_4622584849121354893_17269488712151774796__sz113.3x87.7B24CV11@@.cpbitmap")
        ]
        for (signer, source, destination) in cases {
            func routine(_ src: String, _ dst: String, valid: Bool = true, id: String? = nil) -> Bool {
                AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: valid,
                    signingID: id ?? signer, source: src, destination: dst)
            }
            XCTAssertTrue(routine(source, destination), signer)
            XCTAssertFalse(routine(source, destination, valid: false), signer)
            XCTAssertFalse(routine(source, destination, id: "com.example.fake"), signer)
            XCTAssertFalse(routine(source, destination + ".locked"), signer)
            XCTAssertFalse(routine(source, "/Users/test/Documents/document.locked"), signer)
            XCTAssertFalse(routine("/Users/test/Documents/document.txt", destination), signer)
            if source.hasPrefix("/Users/test/") {
                XCTAssertFalse(routine(source, destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/")), signer)
            }
        }
    }

    func testRecordedMaintenanceShapesKeepExactActorAndDirectoryBoundaries() {
        let sim = "/Users/test/Library/Developer/CoreSimulator/Devices/11111111-1111-1111-1111-111111111111/data/private/var/MobileAsset/AssetsV2/"
        let digest = String(repeating: "a", count: 40)
        let asset = "com_apple_MobileAsset_ActivityChallengeAssets"
        let src = sim + "staging/" + asset + "." + digest
        let dst = sim + asset + "/" + digest + ".asset"
        XCTAssertTrue(AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: true,
            signingID: "com.apple.mobileassetd", source: src, destination: dst))
        XCTAssertFalse(AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: true,
            signingID: "com.apple.mobileassetd", source: src + "x", destination: dst))
        let gallery = "/Users/test/Library/Developer/CoreSimulator/Devices/11111111-1111-1111-1111-111111111111/data/Library/Caches/NanoTimeKit/GallerySnapshots/"
        let module = "/Volumes/Test/project/node_modules/zod/"
        let install = "/Library/InstallerSandboxes/.PKInstallSandboxManager/11111111-1111-1111-1111-111111111111.activeSandbox/Root/Applications/Xcode.app/Contents/lib.dylib"
        for (signer, source, destination) in [
            ("com.apple.fileproviderd", "/Users/test/Library/Application Support/FileProvider/11111111-1111-1111-1111-111111111111/wharf/wharf/propagate/123",
             "/Users/test/Library/Mobile Documents/57T9237FN3~net~whatsapp~WhatsApp/Accounts/123/backup/UserDefaults.plist.enc"),
            ("com.apple.nanotimekitd", gallery + ".face.cpbitmap.mz5e5L", gallery + "face.cpbitmap"),
            ("com.apple.rsync", module + ".parse.d.cts.NJI7WQVin9", module + "parse.d.cts"),
            ("com.apple.installd", install, install + ".patch"),
            ("com.apple.cloudphotod", "/Users/test/Library/Caches/CloudKit/com.apple.cloudphotod/" + digest + "/Assets/object",
             "/Users/test/Pictures/Photos Library.photoslibrary/resources/cpl/cloudsync.noindex/storage/tmp/MediaMetaData_test.cplunknown")
        ] {
            XCTAssertTrue(AppleSyncRenamePolicy.isCacheFinalization(platform: true, signer: signer, source: source, destination: destination))
            XCTAssertFalse(AppleSyncRenamePolicy.isCacheFinalization(platform: false, signer: signer, source: source, destination: destination))
            XCTAssertFalse(AppleSyncRenamePolicy.isCacheFinalization(platform: true, signer: signer, source: source, destination: destination + ".locked"))
        }
    }

    func testTemporaryOutputBoundaries() {
        let pyc = "/build/pycache/decimal.cpython-39.pyc"
        XCTAssertTrue(ScopedUpdaterRenamePolicy.pythonBytecode(source: pyc + ".123456789", destination: pyc))
        XCTAssertFalse(ScopedUpdaterRenamePolicy.pythonBytecode(source: pyc + ".txt", destination: pyc))
        let folder = "/Volumes/Test/codex/sessions/2026/12/08/"
        let src = folder + "rollout-compress-locked-abc123.tmp"
        let dst = folder + "rollout-2026-12-08T14-57-49-01a25584-6552-7721-a64d-5689683b876e.jsonl.zst"
        func matches(_ path: String, _ validated: Bool) -> Bool {
            ScopedUpdaterRenamePolicy.matchesCodexSessionCompression(developerIDValidated: validated,
                teamID: "2DC432GLL2", signingID: "codex", source: src, destination: path)
        }
        XCTAssertTrue(matches(dst, true))
        XCTAssertFalse(matches(dst, false))
        XCTAssertFalse(matches(folder + "rollout-file.jsonl.zst", true))
    }

    func testNestedUpdaterNeedsSignedWhatsAppAndExactPath() {
        let path = "/Applications/WhatsApp.app/Contents/Frameworks/WAAppKitBridge.framework/Versions/A/PlugIns/MacPlugin.bundle/Contents/Frameworks/Sparkle.framework/Versions/B/Autoupdate"
        XCTAssertTrue(ScopedUpdaterRenamePolicy.isStagedUpdaterParent(path: path, team: "57T9237FN3", validated: true))
        XCTAssertFalse(ScopedUpdaterRenamePolicy.isStagedUpdaterParent(path: path, team: "OTHER", validated: true))
        XCTAssertFalse(ScopedUpdaterRenamePolicy.isStagedUpdaterParent(path: path, team: "57T9237FN3", validated: false))
        XCTAssertFalse(ScopedUpdaterRenamePolicy.isStagedUpdaterParent(path: path + ".copy", team: "57T9237FN3", validated: true))
    }

    func testCacheFinalizationDoesNotHideEncryptedReplacement() {
        let tracker = BehaviorTracker()
        let root = "/Users/test/Library/Developer/CoreSimulator/Devices/11111111-1111-1111-1111-111111111111/data/"
        for i in 0..<8 {
            let src = root + "tmp/face\(i).cpbitmap.ab1234"
            let dst = root + "Library/Caches/MappedImageCache/com.apple.ClockKitUI.configurableHands/face\(i).cpbitmap"
            func match(_ platform: Bool, _ target: String) -> Bool {
                AppleSyncRenamePolicy.isCacheFinalization(platform: platform, signer: "com.apple.clockface", source: src, destination: target)
            }
            XCTAssertTrue(match(true, dst))
            XCTAssertFalse(match(false, dst))
            XCTAssertFalse(match(true, dst + ".locked"))
            tracker.recordRename(pid: 10, processGroupID: 10, processPath: "/fixture", source: src,
                destination: dst, routineFinalization: true)
            tracker.recordRename(pid: 11, processGroupID: 11, processPath: "/fixture", source: src, destination: dst,
                replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: true, destinationExisted: true,
                    destinationWasHighEntropyWithoutKnownMagic: false), routineFinalization: true)
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 10))
        XCTAssertNotNil(tracker.extensionChangeBurst(pid: 11))
    }

    func testWhatsAppStagedResourceRequiresValidatedBundleAndDitto() {
        let root = "/Users/test/Library/Caches/net.whatsapp.WhatsApp/org.sparkle-project.Sparkle/Installation/slot/WhatsApp.app/Contents/Resources/Model.momd/"
        func routine(_ src: String, _ dst: String, apple: Bool = true, team: String? = "57T9237FN3") -> Bool {
            ScopedUpdaterRenamePolicy.matchesWhatsAppStagedResourceRename(actorIsAppleDitto: apple,
                validatedBundleTeam: team, source: src, destination: dst)
        }
        XCTAssertTrue(routine(root + ".BC.T_temp", root + "model.mom"))
        XCTAssertFalse(routine(root + ".BC.T_temp", root + "model.mom", apple: false))
        XCTAssertFalse(routine(root + ".BC.T_temp", root + "model.mom", team: nil))
        XCTAssertFalse(routine(root + ".BC.T_temp", root + "model.mom", team: "SPOOF"))
        XCTAssertFalse(routine(root + ".BC.T_temp", root + "model.locked"))
        XCTAssertFalse(routine("/Users/test/Documents/.BC.T_temp", "/Users/test/Documents/model.mom"))
    }

    func testFileProviderNextOutputHydrationRequiresPrivateStagingAndSameUser() {
        let source = "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/247228491"
        let destination = "/Users/test/Documents/Websites/site/.next/server/app/services/ai-integration 2.rsc"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.fileproviderd") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.bird"))
        XCTAssertFalse(routine(source, destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/")))
        XCTAssertFalse(routine(source.replacingOccurrences(of: "247228491", with: "not-a-slot"), destination))
        XCTAssertFalse(routine("/Users/test/Documents/input.rsc", destination))
        XCTAssertFalse(routine(source, "/Users/test/Documents/file.rsc"))
        XCTAssertFalse(routine(source, destination + ".locked"))
    }

    func testGeoServicesResourceRefreshRequiresObservedContainerAndCacheScope() {
        let source = "/Users/test/Library/Containers/com.apple.geod/Data/tmp/D5F22F84-7F03-4991-BB9B-38AB4404EA3B"
        for (folder, file) in [("Resources", "globe-default-iosmac-7420@2x.styl"),
                                ("RegionalResources", "Localized_Poi_TUR_Icons-187.iconconfigpack")] {
            let destination = "/Users/test/Library/Caches/GeoServices/" + folder + "/" + file
            func routine(_ src: String, _ dst: String, platform: Bool = true) -> Bool {
                AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                    signingID: "com.apple.geod", source: src, destination: dst)
            }
            XCTAssertTrue(routine(source, destination))
            XCTAssertFalse(routine(source, destination, platform: false))
            XCTAssertFalse(routine(source, destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/")))
            XCTAssertFalse(routine(source, "/Users/test/Documents/" + file))
            XCTAssertFalse(routine(source.replacingOccurrences(of: "com.apple.geod", with: "com.evil.geod"), destination))
        }
    }

    func testCodexCompressionRequiresValidatedIdentityAndExactSessionOperation() {
        let folder = "/Users/test/.codex/sessions/2026/10/29/"
        func routine(_ src: String, _ dst: String, validated: Bool = true, team: String = "2DC432GLL2") -> Bool {
            ScopedUpdaterRenamePolicy.matchesCodexSessionCompression(developerIDValidated: validated,
                teamID: team, signingID: "codex", source: src, destination: dst)
        }
        XCTAssertTrue(routine(folder + "rollout-compress-e3yOrg.tmp", folder + "rollout-session.jsonl.zst"))
        XCTAssertFalse(routine(folder + "rollout-compress-e3yOrg.tmp", folder + "rollout-session.jsonl.zst", validated: false))
        XCTAssertFalse(routine(folder + "rollout-compress-e3yOrg.tmp", folder + "rollout-session.jsonl.zst", team: "SPOOF"))
        XCTAssertFalse(routine(folder + "rollout-compress-e3yOrg.tmp", "/Users/test/Documents/rollout-session.jsonl.zst"))
        XCTAssertFalse(routine(folder + "rollout-compress-e3yOrg.tmp", folder + "rollout-session.locked"))
        XCTAssertFalse(routine(folder + "document.txt", folder + "rollout-session.jsonl.zst"))
    }

    func test_fileProviderCannotExemptUserDocumentRenames() {
        XCTAssertFalse(AppleSyncRenamePolicy.isRoutineMaintenanceRename(
            isPlatformBinary: true, signingID: "com.apple.fileproviderd",
            source: "/Users/example/Documents/report.pdf",
            destination: "/Users/example/Documents/report.pdf.locked"
        ))
    }

    func testOpenAIUpdaterRenameRequiresSameAppAndVerifiedIdentityCandidate() {
        let app = "/Applications/ChatGPT.app/Contents/"
        let helper = app + "Frameworks/Sparkle.framework/Versions/B/Autoupdate"
        func matches(team: String, destination: String) -> Bool {
            ScopedUpdaterRenamePolicy.matchesOpenAISparkleRename(
                processPath: helper, signingID: "Autoupdate", teamID: team,
                source: app + "Resources/staged", destination: destination
            )
        }
        XCTAssertTrue(matches(team: "2DC432GLL2", destination: app + "Resources/current"))
        XCTAssertFalse(matches(team: "UNRELATED", destination: app + "Resources/current"))
        XCTAssertFalse(matches(team: "2DC432GLL2", destination: "/Users/example/Documents/report.locked"))
    }

    func test_routineMapTmpAndProcessingDestinationsDoNotCountAsRansomwareExtensions() {
        XCTAssertNil(RansomwareRenamePolicy.introducedExtension(
            source: "/tmp/a.old", destination: "/tmp/a.map"
        ))
        XCTAssertNil(RansomwareRenamePolicy.introducedExtension(
            source: "/tmp/a.old", destination: "/tmp/a.tmp"
        ))
        XCTAssertNil(RansomwareRenamePolicy.introducedExtension(
            source: "/tmp/item.cache", destination: "/tmp/item.cache.processing"
        ))
    }

    func test_processingWorkflowBurstDoesNotCountButLockedBurstStillDoes() {
        let tracker = BehaviorTracker()
        let now = Date()

        for index in 0..<8 {
            tracker.recordRename(
                pid: 52, processGroupID: 52, processPath: "/system-service",
                source: "/tmp/work/item-\(index).cache",
                destination: "/tmp/work/item-\(index).cache.processing",
                at: now
            )
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 52, window: 10))

        for index in 0..<8 {
            tracker.recordRename(
                pid: 53, processGroupID: 53, processPath: "/untrusted-actor",
                source: "/tmp/docs/report-\(index).pdf",
                destination: "/tmp/docs/report-\(index).pdf.locked",
                at: now
            )
        }
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 53, window: 10)?.fileCount, 8)
    }

    func test_separatePlatformMvProcessesAggregateByResponsibleLineageAndDirectory() {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        let scope = BehaviorTracker.RenameBurstScope(
            lineage: "responsible:1060",
            destinationDirectory: "/Users/test/Documents/NickScorecard"
        )
        var firstAlertAt: Int?

        for index in 0..<49 {
            let pid = Int32(10_000 + index)
            let source = "/Users/test/Documents/NickScorecard/.document-\(index).tmp"
            let destination = "/Users/test/Documents/NickScorecard/document-\(index).txt.locked"
            tracker.recordCreate(
                pid: 900, processGroupID: 700, processPath: "/bin/zsh",
                path: source, at: now
            )
            tracker.recordRename(
                pid: pid, processGroupID: 700, processPath: "/bin/mv",
                source: source, destination: destination, burstScope: scope,
                at: now.addingTimeInterval(1)
            )
            if detector.evaluateRename(
                pid: pid, processPath: "/bin/mv", source: source,
                destination: destination, burstScope: scope,
                actorIsPlatformBinary: true, actorHasTrustedSigner: true
            ) != nil, firstAlertAt == nil {
                firstAlertAt = index + 1
            }
            tracker.cleanupExited(pid: pid)
        }

        XCTAssertEqual(firstAlertAt, RansomwareDetector.extensionBurstThreshold)
        XCTAssertLessThan(try! XCTUnwrap(firstAlertAt), 50)
        XCTAssertEqual(
            tracker.extensionChangeBurst(pid: -1, burstScope: scope, window: 10)?.fileCount,
            49
        )
    }

    func test_writeThenSwapEncryptedCopiesOverPreexistingDocumentsProducesIncident() throws {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        var incident: RansomwareDetector.RansomwareAlert?
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        for index in 0..<10 {
            let originalURL = root.appendingPathComponent("report\(index).txt")
            let temporaryURL = root.appendingPathComponent("report\(index).tmp")
            let plaintext = Data(String(repeating: "document text \(index)\n", count: 128).utf8)
            try plaintext.write(to: originalURL)
            var encrypted = Data((0..<65_536).map { _ in UInt8.random(in: .min ... .max) })
            encrypted.replaceSubrange(0..<8, with: [0x13, 0x37, 0x42, 0x99, 0x10, 0x20, 0x30, 0x40])
            try encrypted.write(to: temporaryURL)
            let original = originalURL.path
            let temporary = temporaryURL.path
            tracker.recordCreate(
                pid: 50, processGroupID: 50, processPath: "/tmp/actor",
                path: temporary, at: now
            )
            tracker.recordRename(
                pid: 50, processGroupID: 50, processPath: "/tmp/actor",
                source: temporary, destination: original,
                at: now.addingTimeInterval(1),
                replacementEvidence: .init(
                    sourceData: encrypted,
                    destinationData: plaintext,
                    destinationExisted: true
                )
            )
            try FileManager.default.removeItem(at: originalURL)
            try FileManager.default.moveItem(at: temporaryURL, to: originalURL)
            incident = detector.evaluateRename(
                pid: 50, processPath: "/tmp/actor", source: temporary,
                destination: original, actorIsPlatformBinary: false
            ) ?? incident
        }

        XCTAssertNotNil(incident)
        XCTAssertEqual(incident?.renameBurst?.fileCount, 10)
        XCTAssertEqual((try? Data(contentsOf: root.appendingPathComponent("report9.txt")))?.count,
                       65_536)
    }

    func test_cmakeReconfigureLowEntropyReplacementOfExistingFilesProducesNoIncident() throws {
        let tracker = BehaviorTracker()
        let detector = RansomwareDetector(behaviorTracker: tracker)
        let now = Date()
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        for index in 0..<10 {
            let directory = root.appendingPathComponent("dir\(index)", isDirectory: true)
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            let temporaryURL = directory.appendingPathComponent("target.cmake.tmp")
            let finalURL = directory.appendingPathComponent("target.cmake")
            let oldText = Data("set(OLD_VALUE \(index))\n".utf8)
            let newText = Data("set(NEW_VALUE \(index))\n".utf8)
            try oldText.write(to: finalURL)
            try newText.write(to: temporaryURL)
            let temporary = temporaryURL.path
            let final = finalURL.path
            tracker.recordCreate(
                pid: 60, processGroupID: 60, processPath: "/tmp/tool",
                path: temporary, at: now
            )
            tracker.recordRename(
                pid: 60, processGroupID: 60, processPath: "/tmp/tool",
                source: temporary, destination: final,
                at: now.addingTimeInterval(1),
                replacementEvidence: .init(
                    sourceData: newText,
                    destinationData: oldText,
                    destinationExisted: true
                )
            )
            try FileManager.default.removeItem(at: finalURL)
            try FileManager.default.moveItem(at: temporaryURL, to: finalURL)
            XCTAssertNil(detector.evaluateRename(
                pid: 60, processPath: "/tmp/tool", source: temporary,
                destination: final, actorIsPlatformBinary: false
            ))
        }
    }
    func testXCTestSpringBoardFinalizationRequiresExactPairedScope() {
        let root = "/Users/test/Library/Developer/XCTestDevices/E7F31F29-18A3-4CF6-841F-27ED91579EC5/data/"
        let name = "Runner@@en_TR_cache.cpbitmap"
        let source = root + "tmp/" + name + ".CBSxlg"
        let destination = root + "Library/Caches/MappedImageCache/com.apple.springboard-ContentCache/" + name
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.springboard") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.example.springboard"))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.mobileassetd"))
        for dst in [destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/"),
                    destination.replacingOccurrences(of: "E7F31F29-18A3-4CF6-841F-27ED91579EC5", with: UUID().uuidString),
                    destination.replacingOccurrences(of: "com.apple.springboard-", with: "com.example."),
                    destination + ".locked", "/Users/test/Documents/" + name] {
            XCTAssertFalse(routine(source, dst))
        }
        XCTAssertFalse(routine(source.replacingOccurrences(of: "E7F31F29-18A3-4CF6-841F-27ED91579EC5", with: "invalid"), destination))
        XCTAssertFalse(routine(root + "tmp/unrelated.cpbitmap.tmp", destination))
        XCTAssertFalse(routine(root + "Documents/" + name + ".tmp", destination))
    }

    func testSimulatorGeoServicesRefreshUsesExactDeviceAndResourceKinds() {
        let root = "/Users/test/Library/Developer/CoreSimulator/Devices/4242F10B-F3B4-462E-81B4-24045B0DEC08/data/"
        let source = root + "tmp/16923CE1-9679-4C0B-9AE9-CF41AE07501C"
        for (folder, filename) in [("Resources", "globe.styl"),
                                   ("RegionalResources", "icons.iconconfigpack"),
                                   ("RegionalResources", "Switzerland_Transit_Shields-193@3x.icondatapack")] {
            XCTAssertTrue(AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                isPlatformBinary: true, signingID: "com.apple.geod", source: source,
                destination: root + "Library/Caches/GeoServices/" + folder + "/" + filename
            ))
        }
    }

    func testSimulatorGeoServicesRefreshRejectsSpoofedActorsAndBoundaryChanges() {
        let root = "/Users/test/Library/Developer/CoreSimulator/Devices/4242F10B-F3B4-462E-81B4-24045B0DEC08/data/"
        let source = root + "tmp/16923CE1-9679-4C0B-9AE9-CF41AE07501C"
        let destination = root + "Library/Caches/GeoServices/RegionalResources/resource.icondatapack"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.geod") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                isPlatformBinary: platform, signingID: signer, source: src, destination: dst
            )
        }
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.example.geod"))
        for altered in [destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/"),
                        destination.replacingOccurrences(of: "4242F10B-F3B4-462E-81B4-24045B0DEC08", with: UUID().uuidString),
                        destination.replacingOccurrences(of: "RegionalResources/", with: "RegionalResources/nested/"),
                        destination.replacingOccurrences(of: "RegionalResources", with: "Resources"),
                        destination + ".locked", "/Users/test/Documents/resource.icondatapack"] {
            XCTAssertFalse(routine(source, altered))
        }
        for altered in [source.replacingOccurrences(of: "16923CE1-9679-4C0B-9AE9-CF41AE07501C", with: "not-a-uuid"),
                        source.replacingOccurrences(of: "4242F10B-F3B4-462E-81B4-24045B0DEC08", with: "not-a-device"),
                        source.replacingOccurrences(of: "/tmp/", with: "/Documents/"),
                        "/Users/test/Documents/input"] {
            XCTAssertFalse(routine(altered, destination))
        }
    }

    func testFileProviderBackupDatabasePropagationRequiresExactNamesAndBoundaries() {
        let source = "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/253740175"
        let root = "/Users/test/Library/Mobile Documents/57T9237FN3~net~whatsapp~WhatsApp/Accounts/123456/backup/"
        let destination = root + "BackedUpStorageDatabase.sqlite.enc"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.fileproviderd") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertTrue(routine(source, root + "ExtChatDatabase.sqlite.enc"))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.bird"))
        for dst in [destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/"),
                    destination.replacingOccurrences(of: "57T9237FN3", with: "OTHERTEAM"),
                    destination.replacingOccurrences(of: "123456", with: "not-an-account"),
                    destination.replacingOccurrences(of: "/backup/", with: "/documents/"),
                    root + "other.sqlite.enc", root + "nested/BackedUpStorageDatabase.sqlite.enc",
                    destination + ".locked", "/Users/test/Documents/document.enc"] {
            XCTAssertFalse(routine(source, dst))
        }
        XCTAssertFalse(routine(source.replacingOccurrences(of: "253740175", with: "not-a-slot"), destination))
        XCTAssertFalse(routine(source.replacingOccurrences(of: "EC428E58-1A69-4DFA-A6EA-AF1072C33F5A", with: "invalid"), destination))
        XCTAssertFalse(routine("/Users/test/Documents/document.txt", destination))
    }

    func testHostMobileAssetFinalizationRequiresMatchingTypeAndHash() {
        let root = "/System/Library/AssetsV2/"
        let type = "com_apple_MobileAsset_VideoAppsMusicAssets3"
        let hash = "5d84dd6e091d3a5f0a9f48d2267bbde2e47bf6dd"
        let source = root + "staging/" + type + "." + hash
        let destination = root + type + "/" + hash + ".asset"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.mobileassetd") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.example.mobileassetd"))
        for dst in [destination.replacingOccurrences(of: hash, with: String(repeating: "0", count: 40)),
                    destination.replacingOccurrences(of: type, with: "com_apple_MobileAsset_Other"),
                    destination.replacingOccurrences(of: "/System/", with: "/Library/"),
                    destination + ".locked", root + type + "/nested/" + hash + ".asset",
                    "/Users/test/Documents/file.asset"] {
            XCTAssertFalse(routine(source, dst))
        }
        XCTAssertFalse(routine(root + "staging/nested/" + type + "." + hash, destination))
        XCTAssertFalse(routine(source.replacingOccurrences(of: hash, with: "not-a-hash"), destination.replacingOccurrences(of: hash, with: "not-a-hash")))
        XCTAssertFalse(routine("/Users/test/Documents/file", destination))
    }

    func testBirdStringsDataFinalizationRequiresExactIdentityAndPrivateStaging() {
        let source = "/Users/ehsanazish/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/281568549"
        let destination = "/Users/ehsanazish/Library/Application Support/CloudDocs/session/i/f5adc1c.stringsdata"
        func matches(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.bird") -> Bool {
            AppleSyncRenamePolicy.isCacheFinalization(platform: platform, signer: signer, source: src, destination: dst)
        }
        XCTAssertTrue(matches(source, destination))
        XCTAssertFalse(matches(source, destination, platform: false))
        XCTAssertFalse(matches(source, destination, signer: "com.apple.cloudd"))
        XCTAssertFalse(matches(source, destination, signer: "com.apple.fileproviderd"))
        for target in [destination + ".locked", destination.replacingOccurrences(of: "f5adc1c", with: "report"),
                       destination.replacingOccurrences(of: "f5adc1c", with: "abc123"),
                       destination.replacingOccurrences(of: "/session/i/", with: "/session/d/"),
                       destination.replacingOccurrences(of: "/session/i/", with: "/session/i/nested/"),
                       destination.replacingOccurrences(of: "/Users/ehsanazish/", with: "/Users/other/"),
                       "/Users/ehsanazish/Documents/f5adc1c.stringsdata",
                       destination.replacingOccurrences(of: "/session/i/", with: "/session/x/../i/")] {
            XCTAssertFalse(matches(source, target))
        }
        for src in [source.replacingOccurrences(of: "281568549", with: "arbitrary"),
                    source.replacingOccurrences(of: "EC428E58", with: "INVALID!"),
                    source.replacingOccurrences(of: "/propagate/", with: "/propagate/../propagate/"),
                    "/Users/ehsanazish/Documents/file"] {
            XCTAssertFalse(matches(src, destination))
        }
        let tracker = BehaviorTracker()
        for index in 0..<8 {
            let dst = destination.replacingOccurrences(of: "f5adc1c", with: "f5adc1\(index)")
            let routine = matches(source, dst)
            tracker.recordRename(pid: 10, processGroupID: 10, processPath: "/fixture",
                                 source: source, destination: dst, routineFinalization: routine)
            tracker.recordRename(pid: 11, processGroupID: 11, processPath: "/fixture",
                                 source: source, destination: dst, routineFinalization: false)
            tracker.recordRename(pid: 12, processGroupID: 12, processPath: "/fixture",
                                 source: source, destination: dst,
                                 replacementEvidence: .init(sourceIsHighEntropyWithoutKnownMagic: true, destinationExisted: true,
                                                            destinationWasHighEntropyWithoutKnownMagic: false),
                                 routineFinalization: routine)
        }
        XCTAssertNil(tracker.extensionChangeBurst(pid: 10))
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 11)?.newExtension, "stringsdata")
        XCTAssertEqual(tracker.extensionChangeBurst(pid: 12)?.newExtension, "encrypted replacement")
    }

    func testCloudDocsSessionDiaTransferRequiresBirdAndNumericProviderSlot() {
        let source = "/Users/test/Library/Application Support/FileProvider/EC428E58-1A69-4DFA-A6EA-AF1072C33F5A/wharf/wharf/propagate/253802939"
        let destination = "/Users/test/Library/Application Support/CloudDocs/session/i/f460d1b.dia"
        func routine(_ src: String, _ dst: String, platform: Bool = true, signer: String = "com.apple.bird") -> Bool {
            AppleSyncRenamePolicy.isRoutineMaintenanceRename(isPlatformBinary: platform,
                signingID: signer, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, platform: false))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.cloudd"))
        XCTAssertFalse(routine(source, destination, signer: "com.apple.fileproviderd"))
        for dst in [destination.replacingOccurrences(of: "/Users/test/", with: "/Users/other/"),
                    destination.replacingOccurrences(of: "/session/i/", with: "/session/d/"),
                    destination.replacingOccurrences(of: "/session/i/", with: "/session/i/nested/"),
                    destination + ".locked", "/Users/test/Documents/file.dia"] {
            XCTAssertFalse(routine(source, dst))
        }
        XCTAssertFalse(routine(source.replacingOccurrences(of: "253802939", with: "not-a-slot"), destination))
        XCTAssertFalse(routine(source.replacingOccurrences(of: "EC428E58-1A69-4DFA-A6EA-AF1072C33F5A", with: "invalid"), destination))
        XCTAssertFalse(routine("/Users/test/Documents/file", destination))
    }

    func testWhatsAppStagingDiagnosticsPreserveExistingExceptionDecisions() {
        let root = "/Users/test/Library/Caches/net.whatsapp.WhatsApp/org.sparkle-project.Sparkle/Installation/slot/WhatsApp.app/Contents/Resources/Model.momd/"
        let diagnostics = UpdaterRenameDiagnostics()
        for team in [nil, "OTHERTEAM", "57T9237FN3"] as [String?] {
            for apple in [false, true] {
                for destination in [root + "Model.mom", root + "Model.mom.locked", "/Users/test/Documents/Model.mom"] {
                    let decision = ScopedUpdaterRenamePolicy.whatsAppStagedResourceDecision(
                        actorIsAppleDitto: apple, validatedBundleTeam: team,
                        source: root + ".BC.T_input", destination: destination)
                    XCTAssertEqual(decision == .matched,
                        ScopedUpdaterRenamePolicy.matchesWhatsAppStagedResourceRename(
                            actorIsAppleDitto: apple, validatedBundleTeam: team,
                            source: root + ".BC.T_input", destination: destination))
                    diagnostics.record(decision)
                }
            }
        }
        XCTAssertEqual(diagnostics.snapshot(), ["matched": 1, "wrongTeam": 1,
            "validationUnavailable": 1, "shapeMismatch": 15])
        XCTAssertEqual(UpdaterRenameDiagnostics().snapshot().values.reduce(0, +), 0)
    }

    func testReportedWhatsAppFrameworkModelStagingRequiresValidatedTeam() {
        let root = "/Users/test/Library/Caches/net.whatsapp.WhatsApp/org.sparkle-project.Sparkle/Installation/R4c2lLhnc/WhatsApp.app/Contents/Frameworks/SharedModules.framework/Versions/A/Resources/BizModel.momd/"
        let source = root + ".BC.T_Kp4VWg"
        let destination = root + "BizModel_2.22.19.mom"
        func routine(_ src: String, _ dst: String, apple: Bool = true, team: String? = "57T9237FN3") -> Bool {
            ScopedUpdaterRenamePolicy.matchesWhatsAppStagedResourceRename(
                actorIsAppleDitto: apple, validatedBundleTeam: team, source: src, destination: dst)
        }
        XCTAssertTrue(routine(source, destination))
        XCTAssertFalse(routine(source, destination, apple: false))
        XCTAssertFalse(routine(source, destination, team: nil))
        XCTAssertFalse(routine(source, destination, team: "OTHERTEAM"))
        XCTAssertFalse(routine(source, destination + ".locked"))
        XCTAssertFalse(routine(source, destination.replacingOccurrences(of: "R4c2lLhnc", with: "different-slot")))
        XCTAssertFalse(routine(source.replacingOccurrences(of: ".BC.T_", with: "input-"), destination))
        for marker in ["net.whatsapp.WhatsApp", "org.sparkle-project.Sparkle", "WhatsApp.app", "Resources", "BizModel.momd"] {
            let src = source.replacingOccurrences(of: marker, with: "unrelated")
            let dst = destination.replacingOccurrences(of: marker, with: "unrelated")
            XCTAssertFalse(routine(src, dst), marker)
        }
        XCTAssertFalse(routine("/Users/test/Documents/.BC.T_input", "/Users/test/Documents/model.mom"))
    }

}
