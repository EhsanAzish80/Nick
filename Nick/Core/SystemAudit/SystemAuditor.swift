// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import Observation
import os
import Security

// MARK: - SystemAuditorError

/// Errors that `SystemAuditor` can throw.
enum SystemAuditorError: LocalizedError {

    /// A required system tool could not be found or executed.
    case toolUnavailable(path: String)

    /// The command output did not match any expected format.
    case unexpectedOutput(command: String, output: String)

    var errorDescription: String? {
        switch self {
        case .toolUnavailable(let path):
            return "Required system tool not found: \(path)"
        case .unexpectedOutput(let cmd, let out):
            return "Unexpected output from '\(cmd)': \(out)"
        }
    }
}

// MARK: - SystemAuditor

/// Reads macOS security configuration and reports the results as `SystemCheckResult` values.
///
/// `SystemAuditor` is a read-only, snapshot-mode monitor. It runs each check once
/// when `start()` is called (or `runAllChecks()` directly) and stores the results.
/// There is no continuous polling — call `refresh()` to re-run all checks.
///
/// Each check shells out to a specific Apple system utility with a hardcoded path
/// and no user-supplied input, making command injection impossible by design.
///
/// - Note: `remoteLogin` check requires elevated privileges (via `systemsetup`).
///         If permissions are denied it returns `.unknown` gracefully.
@Observable
@MainActor
final class SystemAuditor: MonitorProtocol {

    // MARK: - MonitorProtocol

    let monitorType: MonitorType = .systemAudit
    private(set) var isRunning = false

    // MARK: - Published State

    /// Results from the most recent `runAllChecks()` invocation.
    private(set) var results: [SystemCheckResult] = []

    /// Signals derived from failed or warned checks.
    private var pendingSignals: [ThreatSignal] = []

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "SystemAuditor"
    )

    private let xprotectProvider: @MainActor () async -> XProtectAuditEvidence?

    init(xprotectProvider: @escaping @MainActor () async -> XProtectAuditEvidence? = { nil }) {
        self.xprotectProvider = xprotectProvider
    }

    // MARK: - MonitorProtocol

    /// Runs all security checks once and stores the results.
    func start() async throws {
        guard !isRunning else { return }
        isRunning = true
        defer { isRunning = false }
        let checkResults = await runAllChecks()
        results = checkResults
        pendingSignals = checkResults.compactMap { makeSignal(from: $0) }
        Self.logger.info("System audit complete — \(checkResults.count) checks, \(self.pendingSignals.count) signals")
    }

    /// No-op. `SystemAuditor` is not a continuous monitor.
    func stop() async {
        isRunning = false
    }

    func latestSignals() async -> [ThreatSignal] {
        let signals = pendingSignals
        pendingSignals = []
        return signals
    }

    // MARK: - Public API

    /// Executes all security checks and returns their results.
    ///
    /// - Returns: One `SystemCheckResult` per `SystemCheckType` case.
    func runAllChecks() async -> [SystemCheckResult] {
        await withTaskGroup(of: SystemCheckResult.self) { group in
            for checkType in SystemCheckType.allCases {
                group.addTask { await self.runCheck(checkType) }
            }
            var collected: [SystemCheckResult] = []
            for await result in group { collected.append(result) }
            // Sort by check type order for stable UI display
            return collected.sorted { $0.check.rawValue < $1.check.rawValue }
        }
    }

    /// Runs a single named security check.
    ///
    /// - Parameter type: The check to execute.
    /// - Returns: A `SystemCheckResult` describing the outcome.
    func runCheck(_ type: SystemCheckType) async -> SystemCheckResult {
        Self.logger.debug("Running check: \(type.rawValue)")
        switch type {
        case .sip:              return await checkSIP()
        case .fileVault:        return await checkFileVault()
        case .gatekeeper:       return await checkGatekeeper()
        case .firewall:         return await checkFirewall()
        case .firewallStealth:  return await checkFirewallStealth()
        case .xprotect:         return await checkXProtect()
        case .automaticUpdates: return await checkAutomaticUpdates()
        case .remoteLogin:      return await checkRemoteLogin()
        }
    }

    // MARK: - Individual Checks

    enum ParsedSIPState: Equatable {
        case enabled
        case disabled
        case partiallyDisabled
    }

    /// Parses only the documented first-line states emitted by `csrutil status`.
    /// A custom configuration is not equivalent to fully enabled SIP, even when
    /// individual component lines contain the word "enabled".
    nonisolated static func parseSIPState(from output: String) -> ParsedSIPState? {
        let firstLine = output.split(whereSeparator: \.isNewline).first?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        switch firstLine {
        case "system integrity protection status: enabled.": return .enabled
        case "system integrity protection status: disabled.": return .disabled
        case "system integrity protection status: unknown (custom configuration).",
             "system integrity protection status: enabled (custom configuration).":
            return .partiallyDisabled
        default: return nil
        }
    }

    nonisolated static func sipStatus(from output: String) -> (status: CheckStatus, currentValue: String) {
        switch parseSIPState(from: output) {
        case .enabled: return (.pass, "Enabled")
        case .disabled: return (.fail, "Disabled")
        case .partiallyDisabled: return (.fail, "Partially disabled (custom configuration)")
        case nil: return (.unknown, "Unknown")
        }
    }

    /// Parses the exact state sentence emitted by `socketfilterfw --getglobalstate`.
    nonisolated static func parseFirewallState(from output: String) -> Bool? {
        let normalized = output.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if normalized.hasPrefix("firewall is enabled. (state = ") { return true }
        if normalized == "firewall is disabled. (state = 0)" { return false }
        return nil
    }

    /// Parses the exact state sentence emitted by `socketfilterfw --getstealthmode`.
    nonisolated static func parseFirewallStealthState(from output: String) -> Bool? {
        switch output.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "firewall stealth mode is on": return true
        case "firewall stealth mode is off": return false
        default: return nil
        }
    }

    private func checkSIP() async -> SystemCheckResult {
        let output = (try? await runCommand("/usr/bin/csrutil", args: ["status"])) ?? ""
        let parsed = Self.sipStatus(from: output)

        return SystemCheckResult(
            id: UUID(),
            check: .sip,
            status: parsed.status,
            currentValue: parsed.currentValue,
            expectedValue: "Enabled",
            description: "System Integrity Protection prevents modifications to system files, even by root.",
            recommendation: parsed.status == .fail
                ? "Re-enable SIP by booting to Recovery Mode and running `csrutil enable`."
                : nil
        )
    }

    private func checkFileVault() async -> SystemCheckResult {
        let output = (try? await runCommand("/usr/bin/fdesetup", args: ["status"])) ?? ""
        let isOn = output.contains("FileVault is On")
        let isOff = output.contains("FileVault is Off")

        let status: CheckStatus
        if isOn { status = .pass }
        else if isOff { status = .fail }
        else { status = .unknown }

        let fvCurrentValue: String
        if isOn { fvCurrentValue = "On" }
        else if isOff { fvCurrentValue = "Off" }
        else { fvCurrentValue = "Unknown" }

        return SystemCheckResult(
            id: UUID(),
            check: .fileVault,
            status: status,
            currentValue: fvCurrentValue,
            expectedValue: "On",
            description: "FileVault encrypts the startup disk, protecting data if your Mac is lost or stolen.",
            recommendation: status == .fail ? "Enable FileVault in System Settings → Privacy & Security → FileVault." : nil
        )
    }

    private func checkGatekeeper() async -> SystemCheckResult {
        let output = (try? await runCommand("/usr/sbin/spctl", args: ["--status"])) ?? ""
        let enabled = output.lowercased().contains("assessments enabled")
        let disabled = output.lowercased().contains("assessments disabled")

        let status: CheckStatus
        if enabled { status = .pass }
        else if disabled { status = .fail }
        else { status = .unknown }

        let gkCurrentValue: String
        if enabled { gkCurrentValue = "Assessments enabled" }
        else if disabled { gkCurrentValue = "Assessments disabled" }
        else { gkCurrentValue = "Unknown" }

        return SystemCheckResult(
            id: UUID(),
            check: .gatekeeper,
            status: status,
            currentValue: gkCurrentValue,
            expectedValue: "Assessments enabled",
            description: "Gatekeeper verifies that apps are notarised by Apple before allowing them to run.",
            recommendation: status == .fail ? "Run `sudo spctl --master-enable` in Terminal to re-enable Gatekeeper." : nil
        )
    }

    private func checkFirewall() async -> SystemCheckResult {
        let fwPath = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let output = (try? await runCommand(fwPath, args: ["--getglobalstate"])) ?? ""
        let enabledState = Self.parseFirewallState(from: output)

        let status: CheckStatus
        switch enabledState {
        case true: status = .pass
        case false: status = .fail
        case nil: status = .unknown
        }

        let fwCurrentValue: String
        switch enabledState {
        case true: fwCurrentValue = "Enabled"
        case false: fwCurrentValue = "Disabled"
        case nil: fwCurrentValue = "Unknown"
        }

        return SystemCheckResult(
            id: UUID(),
            check: .firewall,
            status: status,
            currentValue: fwCurrentValue,
            expectedValue: "Enabled",
            description: "The Application Firewall controls which apps may accept incoming network connections.",
            recommendation: status == .fail ? "Enable the firewall in System Settings → Network → Firewall." : nil
        )
    }

    private func checkFirewallStealth() async -> SystemCheckResult {
        let fwPath = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let output = (try? await runCommand(fwPath, args: ["--getstealthmode"])) ?? ""
        let enabledState = Self.parseFirewallStealthState(from: output)

        return SystemCheckResult(
            id: UUID(),
            check: .firewallStealth,
            status: enabledState.map { $0 ? .pass : .fail } ?? .unknown,
            currentValue: enabledState.map { $0 ? "Enabled" : "Disabled" } ?? "Unknown",
            expectedValue: "Enabled",
            description: "Stealth mode causes your Mac to ignore unsolicited probe packets, reducing network visibility.",
            recommendation: enabledState == false
                ? "Enable stealth mode in System Settings → Network → Firewall → Options."
                : nil
        )
    }

    private func checkXProtect() async -> SystemCheckResult {
        let evidence = await xprotectProvider()
        return Self.xprotectResult(evidence: evidence, now: Date())
    }

    nonisolated static func xprotectResult(evidence: XProtectAuditEvidence?, now: Date) -> SystemCheckResult {
        let assessment = evidence?.assessment(at: now) ?? .unverified
        let version = evidence?.installedVersion ?? "Unavailable"
        let status: CheckStatus = assessment == .current ? .pass : (assessment == .updateAvailable ? .warning : .unknown)
        let description: String
        switch assessment {
        case .current: description = "Installed XProtect definitions match the version returned by Apple’s update check."
        case .updateAvailable: description = "Apple’s update check offers version \(evidence?.availableVersion ?? "Unavailable"); version \(version) is installed. This is an update recommendation, not a malware detection."
        case .unverified: description = "Nick could not verify whether Apple offers newer XProtect definitions. A file’s age does not establish that definitions are outdated."
        }
        return SystemCheckResult(id: UUID(), check: .xprotect, status: status,
            currentValue: "Version \(version)", expectedValue: "Matches Apple’s offered version",
            description: description,
            recommendation: assessment == .updateAvailable
                ? "Open System Settings → General → Software Update. Check that Install system data files and security updates is enabled."
                : nil,
            xprotectEvidence: evidence)
    }

    private func checkAutomaticUpdates() async -> SystemCheckResult {
        let prefs = "/Library/Preferences/com.apple.SoftwareUpdate"

        async let dl  = (try? await runCommand("/usr/bin/defaults", args: ["read", prefs, "AutomaticDownload"])) ?? ""
        async let ins = (try? await runCommand("/usr/bin/defaults", args: ["read", prefs, "AutomaticallyInstallMacOSUpdates"])) ?? ""
        async let cri = (try? await runCommand("/usr/bin/defaults", args: ["read", prefs, "CriticalUpdateInstall"])) ?? ""
        async let cfg = (try? await runCommand("/usr/bin/defaults", args: ["read", prefs, "ConfigDataInstall"])) ?? ""

        let values = await [dl, ins, cri, cfg].map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        let allEnabled  = values.allSatisfy { $0 == "1" }
        let someEnabled = values.contains    { $0 == "1" }

        let (status, currentValue, recommendation): (CheckStatus, String, String?)
        if !values.allSatisfy({ $0 == "1" || $0 == "0" }) {
            (status, currentValue, recommendation) = (.unknown, "Unknown", nil)
        } else if allEnabled {
            (status, currentValue, recommendation) = (.pass, "Fully enabled", nil)
        } else if someEnabled {
            (status, currentValue, recommendation) = (
                .pass,
                "Partially enabled",
                "Enable all update types in System Settings → General → Software Update."
            )
        } else {
            (status, currentValue, recommendation) = (
                .fail,
                "Disabled",
                "Enable automatic updates in System Settings → General → Software Update."
            )
        }

        return SystemCheckResult(
            id: UUID(),
            check: .automaticUpdates,
            status: status,
            currentValue: currentValue,
            expectedValue: "Fully enabled",
            description: "Automatic updates ensure security patches are applied promptly.",
            recommendation: recommendation
        )
    }

    private func checkRemoteLogin() async -> SystemCheckResult {
        // The user launchd domain does not describe the system's SSH service.
        let overrides = try? await runCommand("/bin/launchctl", args: ["print-disabled", "system"])
        var enabled = Self.remoteLoginOverride(overrides)
        if enabled == nil {
            let setting = try? await runCommand("/usr/sbin/systemsetup", args: ["-getremotelogin"])
            enabled = Self.remoteLoginSetting(setting)
        }

        return SystemCheckResult(
            id: UUID(),
            check: .remoteLogin,
            status: enabled.map { $0 ? .fail : .pass } ?? .unknown,
            currentValue: enabled.map { $0 ? "Enabled" : "Disabled" } ?? "Unknown",
            expectedValue: "Disabled",
            description: enabled == nil
                ? "Nick couldn’t read the Remote Login setting. Confirm it in System Settings → General → Sharing."
                : "Remote Login enables SSH access to your Mac. Disable it unless actively needed.",
            recommendation: enabled == true ? "Disable Remote Login in System Settings → General → Sharing." : nil
        )
    }

    nonisolated static func remoteLoginOverride(_ output: String?) -> Bool? {
        for line in (output ?? "").split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count == 3, fields[0] == "\"com.openssh.sshd\"", fields[1] == "=>" else { continue }
            if fields[2] == "enabled" { return true }
            if fields[2] == "disabled" { return false }
        }
        return nil
    }

    nonisolated static func remoteLoginSetting(_ output: String?) -> Bool? {
        switch output?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "remote login: on": true
        case "remote login: off": false
        default: nil
        }
    }

    // MARK: - Firewall Allowlist Audit

    /// Reads every entry from the Application Firewall allowlist and checks
    /// whether each path exists, is signed, and lives in a standard location.
    ///
    /// - Returns: A `FirewallAllowlistResult` with per-entry findings.
    ///            An unavailable result preserves failures separately from an empty list.
    func checkFirewallAllowlist() async -> FirewallAllowlistResult {
        let fwPath = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        guard let output = try? await runCommand(fwPath, args: ["--listapps"]),
              output.trimmingCharacters(in: .whitespacesAndNewlines).hasPrefix("Total number of apps = ") else {
            return .unavailable
        }
        let paths   = Self.parseAllowlistPaths(output)
        guard !paths.isEmpty else { return FirewallAllowlistResult(entries: []) }

        // Check each path concurrently on a background thread.
        let entries = await Task.detached(priority: .utility) {
            paths
                .map { Self.checkAllowlistEntry(path: $0) }
                .sorted { $0.path < $1.path }
        }.value

        return FirewallAllowlistResult(entries: entries)
    }

    // MARK: - Private Allowlist Helpers

    /// Extracts every app path from raw `socketfilterfw --listapps` output.
    ///
    /// Each numbered entry appears as `"N :  /path/to/app"`.
    nonisolated private static func parseAllowlistPaths(_ output: String) -> [String] {
        // Each entry spans two consecutive lines:
        //   "N :  /path/to/app"
        //   "  ( Allow    Incoming connections )"  — or "Block"
        // Only collect paths whose status line contains "allow"; blocked apps
        // are already handled by the user and need no recommendations.
        let lines = output.components(separatedBy: "\n")
        var paths: [String] = []

        for (index, line) in lines.enumerated() {
            guard let colonRange = line.range(of: ": ") else { continue }
            let remainder = String(line[colonRange.upperBound...])
                .trimmingCharacters(in: .whitespaces)
            guard remainder.hasPrefix("/") else { continue }

            let statusLine = (index + 1 < lines.count)
                ? lines[index + 1].lowercased()
                : ""
            guard statusLine.contains("allow") else { continue }

            paths.append(remainder)
        }

        return paths
    }

    /// Checks a single firewall-allowlisted path for the three issue types.
    nonisolated private static func checkAllowlistEntry(path: String) -> FirewallAllowlistEntry {
        let name = displayName(for: path)

        // 1. Existence
        guard FileManager.default.fileExists(atPath: path) else {
            return FirewallAllowlistEntry(path: path, displayName: name, issue: .notInstalled)
        }

        // 2. Code signature
        var staticCode: SecStaticCode?
        let url = URL(fileURLWithPath: path)
        let isSigned = SecStaticCodeCreateWithPath(url as CFURL, [], &staticCode) == errSecSuccess
            && staticCode != nil
            && SecStaticCodeCheckValidity(staticCode!, [], nil) == errSecSuccess
        if !isSigned {
            return FirewallAllowlistEntry(path: path, displayName: name, issue: .unsigned)
        }

        // 3. Standard location
        let standardPrefixes = ["/Applications/", "/System/", "/Library/", "/usr/"]
        if !standardPrefixes.contains(where: { path.hasPrefix($0) }) {
            return FirewallAllowlistEntry(path: path, displayName: name, issue: .nonStandardLocation)
        }

        return FirewallAllowlistEntry(path: path, displayName: name, issue: nil)
    }

    /// Derives a short display name from a full path.
    nonisolated private static func displayName(for path: String) -> String {
        let last = (path as NSString).lastPathComponent
        return last.hasSuffix(".app") ? String(last.dropLast(4)) : last
    }

    // MARK: - Signal Conversion

    private func makeSignal(from result: SystemCheckResult) -> ThreatSignal? {
        guard result.status == .fail || result.status == .warning else { return nil }
        return ThreatSignal(
            source: .systemAudit,
            severity: result.impliedSeverity,
            title: "\(result.check.displayName): \(result.currentValue)",
            description: result.description,
            context: ThreatSignalContext(metadata: ["check": result.check.rawValue, "value": result.currentValue])
        )
    }

    // MARK: - Private Helpers

    /// Runs a fixed system tool and propagates launch, timeout and command failures.
    func runCommand(_ path: String, args: [String]) async throws -> String {
        guard FileManager.default.isExecutableFile(atPath: path) else {
            throw SystemAuditorError.toolUnavailable(path: path)
        }
        return try await ScanCommand.run(path, arguments: args)
    }
}
