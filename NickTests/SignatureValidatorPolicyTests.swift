import XCTest
@testable import Nick

final class SignatureValidatorPolicyTests: XCTestCase {

    func test_appleAnchoredSignatureWithoutTeamIDIsStillSigned() {
        XCTAssertEqual(
            SignatureValidator.statusForValidSignature(
                teamID: nil,
                isAppleAnchored: true,
                isAppleIssued: false
            ),
            .signed(teamID: "APPLE_PLATFORM")
        )
    }

    func test_nonAppleSignatureWithoutTeamIDRemainsAdHoc() {
        XCTAssertEqual(
            SignatureValidator.statusForValidSignature(
                teamID: nil,
                isAppleAnchored: false,
                isAppleIssued: false
            ),
            .adHoc
        )
    }

    func test_teamIDTakesPrecedenceOverCertificateFallback() {
        XCTAssertEqual(
            SignatureValidator.statusForValidSignature(
                teamID: "59GAB85EFG",
                isAppleAnchored: false,
                isAppleIssued: true
            ),
            .signed(teamID: "59GAB85EFG")
        )
    }

    func test_teamIDWithoutAppleIssuedChainIsNotTrusted() {
        // A self-signed certificate can claim any Team ID.
        XCTAssertEqual(
            SignatureValidator.statusForValidSignature(
                teamID: "59GAB85EFG",
                isAppleAnchored: false,
                isAppleIssued: false
            ),
            .adHoc
        )
    }
    func test_sealedSystemLocationsSkipExpensiveTrustEvaluation() {
        XCTAssertTrue(SignatureValidator.isSealedSystemBinaryPath(
            "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder"
        ))
        XCTAssertTrue(SignatureValidator.isSealedSystemBinaryPath("/usr/libexec/sharingd"))
        XCTAssertTrue(SignatureValidator.isSealedSystemBinaryPath("/usr/bin/git"))
        XCTAssertTrue(SignatureValidator.isSealedSystemBinaryPath("/bin/ls"))
        XCTAssertTrue(SignatureValidator.isSealedSystemBinaryPath("/sbin/mount"))
    }

    func testWritableMountedVolumesAndFirmlinksStayOutsideReadMutesAndSigningShortcut() {
        for path in [
            "/System/Volumes/Data/Users/example/Documents/test",
            "/System/Volumes/Preboot/test", "/System/Library/AssetsV2/test",
            "/System/Library/Caches/test", "/usr/libexec/cups/test", "/usr/share/snmp/test",
            "/Library/Apple/test", "/System/Applications/../Volumes/Data/test"
        ] {
            XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath(path), path)
            XCTAssertTrue(ExecutionTrustPolicy.shouldScanOnExec(path: path, hasTrustedSigner: false), path)
            if !path.contains("/../") {
                XCTAssertFalse(ExecutionTrustPolicy.sealedReadTargetPrefixes.contains { path.hasPrefix($0) }, path)
            }
        }
    }

    func test_sealedSystemBinaryPreservesSigningIdentifier() {
        XCTAssertEqual(
            SignatureValidator.shared.evaluate(binaryPath: "/bin/zsh"),
            .signed(teamID: "APPLE_PLATFORM", signingID: "com.apple.zsh")
        )
    }

    func test_applePlatformIdentityValidatesWithoutSyntheticTeamOU() async {
        let valid = await Task.detached(priority: .utility) {
            SignatureValidator.shared.validatesDeveloperIdentity(
                binaryPath: "/bin/zsh",
                teamID: "APPLE_PLATFORM",
                signingIdentifier: "com.apple.zsh"
            )
        }.value
        XCTAssertTrue(valid)
        XCTAssertFalse(SignatureValidator.shared.validatesDeveloperIdentity(
            binaryPath: "/private/tmp/not-a-sealed-apple-binary",
            teamID: "APPLE_PLATFORM",
            signingIdentifier: "com.apple.zsh"
        ))
    }

    func test_verifiedBuiltInIdentitiesMatchInstalledAppleBinaries() async {
        let verified: [(String, SigningIdentity)] = [
            (
                "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal",
                SigningIdentity(teamID: "APPLE_PLATFORM", signingID: "com.apple.Terminal")
            ),
            (
                "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder",
                SigningIdentity(teamID: "APPLE_PLATFORM", signingID: "com.apple.finder")
            ),
            (
                "/Applications/Xcode.app/Contents/MacOS/Xcode",
                SigningIdentity(teamID: "59GAB85EFG", signingID: "com.apple.dt.Xcode")
            )
        ]

        XCTAssertEqual(TrustedProcessList.builtInIdentities, Set(verified.map(\.1)))
        let observed = await Task.detached(priority: .utility) {
            verified.map { path, _ in
                SigningIdentity(status: SignatureValidator.shared.evaluate(binaryPath: path))
            }
        }.value
        for ((path, expectedIdentity), actualIdentity) in zip(verified, observed) {
            XCTAssertEqual(actualIdentity, expectedIdentity, "Unexpected installed signature for \(path)")
        }
    }

    func test_writableAndThirdPartyLocationsStillRequireValidation() {
        XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath(
            "/Applications/Example.app/Contents/MacOS/Example"
        ))
        XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath(
            "/Library/PrivilegedHelperTools/example"
        ))
        XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath("/usr/local/bin/tool"))
        XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath("/Users/example/tool"))
        XCTAssertFalse(SignatureValidator.isSealedSystemBinaryPath("/private/tmp/tool"))
    }

    @MainActor
    func test_backfillSettlesMissingPathAndPreservesProcessEvidence() async {
        let start = Date(timeIntervalSince1970: 1_700_000_000)
        let process = NickProcessInfo(
            pid: 42,
            path: "",
            name: "restricted",
            parentPID: 1,
            parentName: "launchd",
            signingStatus: .pending,
            metadata: ProcessMetadata(user: "root", startTime: start, arguments: ["--flag"])
        )
        var updates: [NickProcessInfo] = []

        await SignatureValidator.shared.backfill(processes: [process]) { updated in
            updates.append(updated)
        }

        XCTAssertEqual(updates.count, 1)
        XCTAssertEqual(updates[0].signingStatus, .unknown)
        XCTAssertEqual(updates[0].parentName, "launchd")
        XCTAssertEqual(updates[0].user, "root")
        XCTAssertEqual(updates[0].startTime, start)
        XCTAssertEqual(updates[0].arguments, ["--flag"])
    }
}
