// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Darwin
import Foundation
import Security
import os

/// Validates a third-party actor against Apple's Developer ID Application
/// anchor off the Endpoint Security authorization path. Results are cached by
/// cdhash, never by a caller-supplied Team ID.
final class DeveloperIDTrustValidator: @unchecked Sendable {
    static let shared = DeveloperIDTrustValidator()
    private let lock = NSLock()
    private var cache: [Data: Bool] = [:]
    private var appleImageCache: [Data: Bool] = [:]
    private struct DistributionEntry {
        let verdict: DistributionVerdict
        let identifier: String?
        let team: String?
        func information(hash: Data) -> [String: Any] {
            var info: [String: Any] = [kSecCodeInfoUnique as String: hash]
            info[kSecCodeInfoIdentifier as String] = identifier
            info[kSecCodeInfoTeamIdentifier as String] = team
            return info
        }
    }
    private var distributionCache: [Data: DistributionEntry] = [:]
    private var refreshing = Set<Data>()
    private var preparedOwningApps = Set<Data>()

    // An expired rejection remains untrusted while a single background
    // recheck runs. Never route a previously denied image to a fail-open timer.
    func refreshRejectedImage(hash: Data, path: String, team: String?, queue: DispatchQueue) -> Bool {
        let reservation = lock.withLock { () -> (rejected: Bool, start: Bool) in
            guard let entry = distributionCache[hash], entry.verdict.status != 0 else { return (false, false) }
            guard entry.verdict.cached(at: ProcessInfo.processInfo.systemUptime) == nil,
                  refreshing.count < 16, refreshing.insert(hash).inserted else { return (true, false) }
            return (true, true)
        }
        if reservation.start {
            queue.async { [self] in
                defer { lock.withLock { _ = refreshing.remove(hash) } }
                guard let info = distributionSigningInformation(path: path),
                      info[kSecCodeInfoUnique as String] as? Data == hash else { return }
                prepareOwningApp(path: path, actorHash: hash, actorTeam: team)
            }
        }
        return reservation.rejected
    }
    private var owningApps: [Data: CredentialAccessPolicy.ValidatedIdentity] = [:]

    func needsOwningAppPreparation(cdhash: Data) -> Bool {
        lock.withLock { !preparedOwningApps.contains(cdhash) }
    }

    func cachedOwningApp(cdhash: Data) -> CredentialAccessPolicy.ValidatedIdentity? {
        lock.withLock { owningApps[cdhash] }
    }

    /// Bind a validated helper image to a containing app signed by the same
    /// distribution team. No filesystem or certificate work occurs on AUTH.
    func prepareOwningApp(path: String, actorHash: Data, actorTeam: String?) {
        let diagnosticStarted = CredentialAuthDiagnostics.shared.begin(.owningApp)
        defer { CredentialAuthDiagnostics.shared.end(.owningApp, since: diagnosticStarted) }
        lock.withLock {
            if distributionCache[actorHash] != nil { preparedOwningApps.insert(actorHash) }
        }
        guard let actorTeam, !actorTeam.isEmpty, cachedValidation(cdhash: actorHash) == true,
              let range = path.range(of: ".app/") else { return }
        let appPath = String(path[..<range.lowerBound]) + ".app"
        guard let info = distributionSigningInformation(path: appPath),
              info[kSecCodeInfoTeamIdentifier as String] as? String == actorTeam,
              let identifier = info[kSecCodeInfoIdentifier as String] as? String else { return }
        let identity = CredentialAccessPolicy.ValidatedIdentity(bundleID: identifier, teamID: actorTeam,
            signingValidated: true, isApplePlatform: false)
        lock.withLock { owningApps[actorHash] = identity }
    }

    func cachedValidation(cdhash: Data) -> Bool? {
        lock.withLock { distributionCache[cdhash]?.verdict.cached(at: ProcessInfo.processInfo.systemUptime) }
    }

    func distributionStatus(cdhash: Data) -> Int32? {
        lock.withLock { distributionCache[cdhash]?.verdict.status }
    }

    func validatedDistributionTeam(path: String) -> String? {
        validatedDistributionInformation(path: path)?[kSecCodeInfoTeamIdentifier as String] as? String
    }

    func validatedDistributionIdentity(path: String) -> CredentialAccessPolicy.ValidatedIdentity? {
        // Read the identifier from the same code object used for validation.
        guard let info = distributionSigningInformation(path: path),
              let identifier = info[kSecCodeInfoIdentifier as String] as? String,
              let team = info[kSecCodeInfoTeamIdentifier as String] as? String else { return nil }
        return .init(bundleID: identifier, teamID: team, signingValidated: true, isApplePlatform: false)
    }

    private func validatedDistributionInformation(path: String) -> [String: Any]? {
        let diagnosticStarted = CredentialAuthDiagnostics.shared.begin(.distributionTeam)
        defer { CredentialAuthDiagnostics.shared.end(.distributionTeam, since: diagnosticStarted) }
        return distributionSigningInformation(path: path)
    }

    /// Own-store authorization also accepts Apple's Mac App Store distribution
    /// certificate, not merely Developer ID. Kernel IDs are compared separately.
    func isValidatedDistribution(path: String) -> Bool {
        distributionSigningInformation(path: path) != nil
    }

    private func distributionSigningInformation(path: String) -> [String: Any]? {
        let diagnosticStarted = CredentialAuthDiagnostics.shared.begin(.distribution)
        defer { CredentialAuthDiagnostics.shared.end(.distribution, since: diagnosticStarted) }
        var code: SecStaticCode?
        var information: CFDictionary?
        guard diagnosticCreateCode(path: path, code: &code) == errSecSuccess,
              let code,
              SecCodeCopySigningInformation(code, [], &information) == errSecSuccess,
              let hash = (information as? [String: Any])?[kSecCodeInfoUnique as String] as? Data,
              !hash.isEmpty else { return nil }
        // Generic information contains the cdhash without the certificate chain.
        if let entry = lock.withLock({ distributionCache[hash] }),
           let cached = entry.verdict.cached(at: ProcessInfo.processInfo.systemUptime) {
            CredentialAuthDiagnostics.shared.count(.distributionCacheHit)
            return cached ? entry.information(hash: hash) : nil
        }
        CredentialAuthDiagnostics.shared.count(.distributionCacheMiss)
        guard diagnosticSigningInformation(code, information: &information) == errSecSuccess,
              let info = information as? [String: Any],
              info[kSecCodeInfoUnique as String] as? Data == hash else { return nil }
        var requirement: SecRequirement?
        let text = "anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.13] exists or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return nil }
        let flags = UInt32(kSecCSDoNotValidateResources) | (UInt32(1) << 30) | (UInt32(1) << 31)
        let status = diagnosticCheckValidity(code, flags: SecCSFlags(rawValue: flags), requirement: requirement)
        lock.withLock {
            if status != errSecSuccess { owningApps.removeValue(forKey: hash) }
            if distributionCache.count >= 4096, distributionCache[hash] == nil, let key = distributionCache.keys.first {
                distributionCache.removeValue(forKey: key)
                preparedOwningApps.remove(key)
                owningApps.removeValue(forKey: key)
            }
            distributionCache[hash] = DistributionEntry(
                verdict: DistributionVerdict(status: status, checkedAt: ProcessInfo.processInfo.systemUptime),
                identifier: info[kSecCodeInfoIdentifier as String] as? String,
                team: info[kSecCodeInfoTeamIdentifier as String] as? String)
        }
        return status == errSecSuccess ? info : nil
    }

    /// Verify an exited parent's exact captured image, without querying a PID
    /// that may have exited or been reused by the time queued work runs.
    func validatesUpdater(path: String, hash: Data, team: String) -> Bool {
        guard let info = distributionSigningInformation(path: path) else { return false }
        return info[kSecCodeInfoUnique as String] as? Data == hash
            && info[kSecCodeInfoTeamIdentifier as String] as? String == team
    }

    func isAppleImage(path: String, expectedHash: Data) -> Bool {
        let diagnosticStarted = CredentialAuthDiagnostics.shared.begin(.appleImage)
        defer { CredentialAuthDiagnostics.shared.end(.appleImage, since: diagnosticStarted) }
        if let cached = lock.withLock({ appleImageCache[expectedHash] }) { return cached }
        var code: SecStaticCode?
        var information: CFDictionary?
        var requirement: SecRequirement?
        guard diagnosticCreateCode(path: path, code: &code) == errSecSuccess,
              let code,
              diagnosticSigningInformation(code, information: &information) == errSecSuccess,
              let info = information as? [String: Any],
              info[kSecCodeInfoUnique as String] as? Data == expectedHash,
              SecRequirementCreateWithString("anchor apple" as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        let valid = diagnosticCheckValidity(code, flags: SecCSFlags(rawValue: kSecCSDoNotValidateResources), requirement: requirement) == errSecSuccess
        lock.withLock { appleImageCache[expectedHash] = valid }
        return valid
    }

    func isValidated(path: String) -> Bool {
        let diagnosticStarted = CredentialAuthDiagnostics.shared.begin(.validated)
        defer { CredentialAuthDiagnostics.shared.end(.validated, since: diagnosticStarted) }
        var code: SecStaticCode?
        guard diagnosticCreateCode(path: path, code: &code) == errSecSuccess,
              let code else { return false }
        var info: CFDictionary?
        guard diagnosticSigningInformation(code, information: &info) == errSecSuccess,
              let dict = info as? [String: Any],
              let cdhash = dict[kSecCodeInfoUnique as String] as? Data else { return false }
        if let cached = lock.withLock({ cache[cdhash] }) {
            CredentialAuthDiagnostics.shared.count(.validatedCacheHit)
            return cached
        }
        CredentialAuthDiagnostics.shared.count(.validatedCacheMiss)

        var requirement: SecRequirement?
        let text = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists"
        guard SecRequirementCreateWithString(text as CFString, [], &requirement) == errSecSuccess,
              let requirement else { return false }
        // Security exposes these CSCommon flags to C but not Swift in every SDK.
        // Values are stable API constants: revocation 1<<30, expiration 1<<31.
        let enforceRevocation = UInt32(1) << 30
        let considerExpiration = UInt32(1) << 31
        let rawFlags = UInt32(kSecCSDoNotValidateResources)
            | enforceRevocation
            | considerExpiration
        let valid = diagnosticCheckValidity(code, flags: SecCSFlags(rawValue: rawFlags), requirement: requirement) == errSecSuccess
        lock.withLock { cache[cdhash] = valid }
        return valid
    }
    private func diagnosticCreateCode(path: String, code: inout SecStaticCode?) -> OSStatus {
        let started = CredentialAuthDiagnostics.shared.begin(.staticCode)
        let status = SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code)
        CredentialAuthDiagnostics.shared.end(.staticCode, since: started, status: status)
        return status
    }
    private func diagnosticSigningInformation(_ code: SecStaticCode, information: inout CFDictionary?) -> OSStatus {
        let started = CredentialAuthDiagnostics.shared.begin(.signingInformation)
        let status = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
        CredentialAuthDiagnostics.shared.end(.signingInformation, since: started, status: status)
        if status != errSecSuccess { CredentialAuthDiagnostics.shared.count(.signingInformationFailure) }
        return status
    }
    private func diagnosticCheckValidity(_ code: SecStaticCode, flags: SecCSFlags, requirement: SecRequirement) -> OSStatus {
        let started = CredentialAuthDiagnostics.shared.begin(.validity)
        let status = SecStaticCodeCheckValidity(code, flags, requirement)
        CredentialAuthDiagnostics.shared.end(.validity, since: started, status: status)
        if status != errSecSuccess { CredentialAuthDiagnostics.shared.count(.validityFailure) }
        return status
    }

}

// MARK: - RemediationEngine

/// Orchestrates automated threat response:
/// 1. Sends `SIGKILL` to the offending process
/// 2. Quarantines the threat file
/// 3. Quarantines persistence mechanisms (LaunchAgents / LaunchDaemons)
///
/// All methods are synchronous and must be called from a background queue
/// (never from the ES callback queue directly).
final class RemediationEngine {
    private static let programArgumentsKey = decode(
        "UHJvZ3JhbUFyZ3VtZW50cw=="
    )

    private static func decode(_ base64: String) -> String {
        guard let data = Data(base64Encoded: base64),
              let value = String(data: data, encoding: .utf8)
        else { preconditionFailure("Invalid encoded policy literal") }
        return value
    }

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "RemediationEngine"
    )

    private let quarantineManager: QuarantineManager

    // MARK: - Init

    init(quarantineManager: QuarantineManager) {
        self.quarantineManager = quarantineManager
    }

    // MARK: - Public API

    /// Full remediation pipeline for a confirmed threat.
    ///
    /// - Returns: A `RemediationReport` describing every action taken.
    func remediate(
        threatPath:  String,
        hash:        String,
        threatName:  String,
        processPath: String,
        pid:         Int32,
        processIdentity: ProcessInstanceIdentity?,
        actorAuditToken: audit_token_t,
        terminateProcess: Bool = true,
        sourceEventID: UUID? = nil
    ) -> RemediationReport {
        var actions: [RemediationAction] = []

        // 1. Kill the offending process immediately
        if terminateProcess {
            actions.append(killProcess(pid: pid, expectedIdentity: processIdentity, auditToken: actorAuditToken))
        }

        // 2. Quarantine the threat file. Never delete as a fallback: a failed
        // quarantine must remain recoverable and visible to the user.
        let quarantineResult = quarantineManager.quarantine(
            filePath:    threatPath,
            hash:        hash,
            threatName:  threatName,
            severity:    "critical",
            processPath: processPath,
            pid:         pid
        )
        let record: QuarantineRecord?
        let quarantineFailure: QuarantineFailure?
        switch quarantineResult {
        case .success(let value):
            record = value
            quarantineFailure = nil
        case .failure(let failure):
            record = nil
            quarantineFailure = failure
        }
        actions.append(RemediationAction(
            type:    .quarantineFile,
            target:  threatPath,
            success: record != nil,
            detail:  record != nil
                ? "Moved to quarantine vault"
                : (quarantineFailure?.statusLine ?? "Failed to quarantine — file was not deleted"),
            quarantineFailure: quarantineFailure
        ))

        // 3. Remove persistence mechanisms that reference the threat
        actions.append(contentsOf: cleanPersistence(threatPath: threatPath))

        let report = RemediationReport(
            timestamp:        Date(),
            threatPath:       threatPath,
            threatName:       threatName,
            quarantineRecord: record,
            actions:          actions,
            sourceEventID: sourceEventID,
            sourceSHA256: hash
        )

        let succeeded = actions.filter(\.success).count
        Self.logger.info("Remediation complete for '\(threatPath)': \(succeeded)/\(actions.count) action(s) succeeded")
        return report
    }

    // MARK: - Private Steps

    private func killProcess(pid: Int32, expectedIdentity: ProcessInstanceIdentity?, auditToken: audit_token_t) -> RemediationAction {
        let response = RansomwareTerminationPolicy.containWriter(pid: pid, expected: expectedIdentity, auditToken: auditToken)
        return RemediationAction(
            type: .killProcess, target: "PID \(pid)",
            success: response == .signalSent, detail: response.detail
        )
    }

    /// Finds and quarantines `.plist` files in LaunchAgent / LaunchDaemon directories
    /// that explicitly reference `threatPath`.
    private func cleanPersistence(threatPath: String) -> [RemediationAction] {
        var actions: [RemediationAction] = []

        var launchDirs: Set<String> = [
            "/Library/LaunchAgents",
            "/Library/LaunchDaemons",
        ]
        let components = URL(fileURLWithPath: threatPath).standardizedFileURL.pathComponents
        if components.count > 2, components[1] == "Users" {
            launchDirs.insert("/Users/\(components[2])/Library/LaunchAgents")
        }

        for dir in launchDirs {
            for plistPath in maliciousPlists(in: dir, referencingPath: threatPath) {
                guard let hash = sha256(of: plistPath) else {
                    actions.append(RemediationAction(
                        type: .removeLaunchItem, target: plistPath,
                        success: false, detail: "Could not hash persistence item; left unchanged"
                    ))
                    continue
                }
                let result = quarantineManager.quarantine(
                    filePath: plistPath,
                    hash: hash,
                    threatName: "Persistence linked to quarantined threat",
                    severity: "high",
                    processPath: threatPath,
                    pid: 0
                )
                let succeeded: Bool
                let failure: QuarantineFailure?
                switch result {
                case .success: succeeded = true; failure = nil
                case .failure(let value): succeeded = false; failure = value
                }
                actions.append(RemediationAction(
                    type: .removeLaunchItem,
                    target: plistPath,
                    success: succeeded,
                    detail: succeeded
                        ? "Persistence plist moved to quarantine"
                        : "Failed to quarantine plist; left unchanged",
                    quarantineFailure: failure
                ))
            }
        }

        return actions
    }

    /// Returns paths of `.plist` files in `directory` whose `Program` or
    /// `ProgramArguments[0]` explicitly references `targetPath`.
    ///
    /// - Important: Only returns non-Apple plists that contain the exact,
    ///   standardized absolute threat path. Matching plists are quarantined, never deleted.
    private func maliciousPlists(in directory: String, referencingPath targetPath: String) -> [String] {
        let fm = FileManager.default
        guard let files = try? fm.contentsOfDirectory(atPath: directory) else { return [] }

        let normalizedTarget = URL(fileURLWithPath: targetPath).standardizedFileURL.path
        var matches: [String] = []

        for file in files where file.hasSuffix(".plist") && !file.hasPrefix("com.apple.") {
            let fullPath = (directory as NSString).appendingPathComponent(file)

            guard let data  = fm.contents(atPath: fullPath),
                  let plist = try? PropertyListSerialization.propertyList(
                      from: data, format: nil) as? [String: Any]
            else { continue }

            let candidates = ([plist["Program"] as? String].compactMap { value in value })
                + (plist[Self.programArgumentsKey] as? [String] ?? [])
            let hasExactReference = candidates.contains { candidate in
                guard candidate.hasPrefix("/") else { return false }
                return URL(fileURLWithPath: candidate).standardizedFileURL.path == normalizedTarget
            }
            if hasExactReference { matches.append(fullPath) }
        }

        return matches
    }

    private func sha256(of path: String) -> String? {
        guard let data = FileManager.default.contents(atPath: path) else { return nil }
        return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }
}
