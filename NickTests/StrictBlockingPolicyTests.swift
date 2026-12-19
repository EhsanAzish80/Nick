// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class StrictBlockingPolicyTests: XCTestCase {
    private let signedHigh = ThreatIntelligenceBundlePayload.Rule(
        identifier: "signed.high",
        confidence: .high,
        blockable: true
    )
    private let signedReview = ThreatIntelligenceBundlePayload.Rule(
        identifier: "signed.review",
        confidence: .review,
        blockable: false
    )

    func testLoginDatabaseReadRequiresEligibleRuleAndUntrustedSameUserReader() {
        let rule = ThreatIntelligenceBundlePayload.Rule(
            identifier: "credential_store_access", confidence: .high, blockable: true)
        let folder = "/private/tmp/fixture/Library/Keychains/"
        func blocked(_ file: String = "login.keychain-db", actor: uid_t = 501,
                     trusted: Bool = false, writing: Bool = false, allowed: Bool = false,
                     strict: Bool = true, flags: UInt32 = ExecutionTrustPolicy.csValid, stopped: Bool = false, eligible: Bool = true) -> Bool {
            let policy = StrictBlockingPolicy(
                configuration: .init(strictModeEnabled: strict, blockingKillSwitch: stopped),
                signedRules: eligible ? [rule] : [])
            return CredentialAccessPolicy.denyLoginKeychainRead(
                path: folder + file, actorUID: actor, ownerUID: 501, writeCapable: writing,
                trustedReader: trusted, explicitlyAllowed: allowed,
                ruleEnabled: policy.allowsLoginKeychainProtection(codeFlags: flags))
        }
        XCTAssertTrue(blocked())
        XCTAssertTrue(blocked("login.keychain"))
        XCTAssertFalse(blocked(strict: false))
        XCTAssertFalse(blocked(strict: false, flags: ExecutionTrustPolicy.csPlatformBinary))
        XCTAssertFalse(blocked(strict: false, flags: ExecutionTrustPolicy.csValid | ExecutionTrustPolicy.csPlatformBinary))
        let adHoc = ExecutionTrustPolicy.csValid | ExecutionTrustPolicy.csAdhoc
        for flags: UInt32 in [0, adHoc, 0x20002] {
            XCTAssertTrue(blocked(strict: false, flags: flags))
            XCTAssertFalse(blocked(strict: false, flags: flags, stopped: true))
            XCTAssertFalse(blocked(strict: false, flags: flags, eligible: false))
            XCTAssertFalse(blocked(trusted: true, strict: false, flags: flags))
            XCTAssertFalse(blocked(writing: true, strict: false, flags: flags))
            XCTAssertFalse(blocked(allowed: true, strict: false, flags: flags))
            XCTAssertFalse(blocked(actor: 502, strict: false, flags: flags))
            XCTAssertFalse(blocked("login.keychain-db-wal", strict: false, flags: flags))
        }
        XCTAssertFalse(blocked(stopped: true))
        XCTAssertFalse(blocked(eligible: false))
        XCTAssertFalse(blocked(trusted: true))
        XCTAssertFalse(blocked(writing: true))
        XCTAssertFalse(blocked(allowed: true))
        XCTAssertFalse(blocked(actor: 0))
        XCTAssertFalse(blocked(actor: 502))
        for name in ["login.keychain-db-wal", "login.keychain-db-shm", "other.keychain-db",
                     "System.keychain", "nested/login.keychain-db", "login.keychain-db.bak"] {
            XCTAssertFalse(blocked(name), name)
        }
    }

    func test_strictModeIsOffByDefault() {
        let policy = StrictBlockingPolicy(signedRules: [signedHigh])
        XCTAssertFalse(policy.allowsRule("signed.high"))
        XCTAssertTrue(policy.allowsAnyBlocking, "Existing exact-hash protection stays active")
    }

    func test_onlySignedHighConfidenceBlockableRuleCanEnforce() {
        let policy = StrictBlockingPolicy(
            configuration: .init(strictModeEnabled: true, blockingKillSwitch: false),
            signedRules: [signedHigh, signedReview]
        )
        XCTAssertTrue(policy.allowsRule("signed.high"))
        XCTAssertFalse(policy.allowsRule("signed.review"))
        XCTAssertFalse(policy.allowsRule("unsigned.high"))
    }

    func test_killSwitchDisablesExactAndRuleBlocking() {
        let policy = StrictBlockingPolicy(
            configuration: .init(strictModeEnabled: true, blockingKillSwitch: true),
            signedRules: [signedHigh]
        )
        XCTAssertFalse(policy.allowsAnyBlocking)
        XCTAssertFalse(policy.allowsRule("signed.high"))
    }

    func test_settingsRecordDefaultsSafelyAndUpdatesAtomically() throws {
        let policy = StrictBlockingPolicy(signedRules: [signedHigh])
        policy.update(settingsRecord: Data("not-json".utf8))
        XCTAssertEqual(policy.currentConfiguration, .safeDefault)

        let payload = try JSONSerialization.data(withJSONObject: [
            "strictModeEnabled": true,
            "blockingKillSwitch": false
        ])
        let record = try JSONEncoder().encode(
            PrivilegedIncidentStoreRecord(revision: 3, payload: payload)
        )
        policy.update(settingsRecord: record)
        XCTAssertTrue(policy.allowsRule("signed.high"))
    }
}

extension StrictBlockingPolicyTests {
    func testDefaultRansomwareRequiresSignedHighConfidenceEligibilityAndHonorsKillSwitch() {
        let rule = ThreatIntelligenceBundlePayload.Rule(
            identifier: "mass_file_rename", confidence: .high, blockable: true
        )
        let policy = StrictBlockingPolicy(signedRules: [rule])
        XCTAssertTrue(policy.allowsRansomwareRenameProtection())
        XCTAssertFalse(policy.allowsRule("mass_file_rename"))
        XCTAssertFalse(policy.allowsRule("credential_store_access"))
        policy.update(signedRules: [])
        XCTAssertFalse(policy.allowsRansomwareRenameProtection())
        policy.update(signedRules: [.init(identifier: "mass_file_rename", confidence: .review, blockable: true)])
        XCTAssertFalse(policy.allowsRansomwareRenameProtection())
        policy.update(signedRules: [.init(identifier: "mass_file_rename", confidence: .high, blockable: false)])
        XCTAssertFalse(policy.allowsRansomwareRenameProtection())
        let stopped = StrictBlockingPolicy(
            configuration: .init(strictModeEnabled: false, blockingKillSwitch: true),
            signedRules: [rule]
        )
        XCTAssertFalse(stopped.allowsRansomwareRenameProtection())
    }

    func testDefaultCredentialProtectionRequiresSignedPolicyAndHonorsKillSwitch() {
        let rule = ThreatIntelligenceBundlePayload.Rule(
            identifier: "credential_store_access", confidence: .high, blockable: true
        )
        let policy = StrictBlockingPolicy(signedRules: [rule])
        XCTAssertTrue(policy.allowsCredentialReadProtection())
        XCTAssertFalse(policy.allowsRule("keychain_store_transfer"))
        XCTAssertFalse(policy.currentConfiguration.strictModeEnabled)
        policy.update(signedRules: [])
        XCTAssertFalse(policy.allowsCredentialReadProtection())
        policy.update(signedRules: [.init(identifier: rule.identifier, confidence: .review, blockable: true)])
        XCTAssertFalse(policy.allowsCredentialReadProtection())
        policy.update(signedRules: [.init(identifier: rule.identifier, confidence: .high, blockable: false)])
        XCTAssertFalse(policy.allowsCredentialReadProtection())
        let stopped = StrictBlockingPolicy(
            configuration: .init(strictModeEnabled: false, blockingKillSwitch: true), signedRules: [rule]
        )
        XCTAssertFalse(stopped.allowsCredentialReadProtection())
    }
}
