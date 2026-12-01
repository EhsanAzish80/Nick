// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

@testable import Nick

// QuarantineManager and QuarantineDatabase are compiled directly into the
// unit-test bundle so their actual file-operation paths can be exercised. The
// shipping extension sources remain independent of the app module; these
// aliases supply the shared wire types only inside NickTests.
typealias QuarantineFailure = Nick.QuarantineFailure
typealias QuarantineFailureReason = Nick.QuarantineFailureReason
typealias QuarantineRecord = Nick.QuarantineRecord

typealias FileIdentity = Nick.FileIdentity
typealias QuarantineMovePolicy = Nick.QuarantineMovePolicy

enum QuarantineRestorePolicy {
    static func canonicalPathForLegacyRecord(_ path: String) -> String {
        Nick.QuarantineRestorePolicy.canonicalPathForLegacyRecord(path)
    }

    static func restoredPermissions(_ storedPermissions: UInt16?) -> UInt16 {
        Nick.QuarantineRestorePolicy.restoredPermissions(storedPermissions)
    }
}

// Attribution source is compiled into NickTests as well as the extension.
typealias CredentialAuthDiagnostics = Nick.CredentialAuthDiagnostics
typealias AuthLatencyWindow = Nick.AuthLatencyWindow
typealias BoundedAttributionCache<Key: Hashable, Value> = Nick.BoundedAttributionCache<Key, Value>
