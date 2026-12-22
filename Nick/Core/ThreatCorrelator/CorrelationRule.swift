// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - CorrelationRule

/// A single rule evaluated by `ThreatCorrelator` against a window of signals.
///
/// Rules are composable: each rule defines a `match` closure that decides whether
/// a given set of signals constitutes the threat scenario and, if so, returns a
/// ready-to-emit `ThreatAlert`.
///
/// Adding new rules requires no changes to `ThreatCorrelator` — just append to
/// `CorrelationRule.standard`.
struct CorrelationRule: Sendable {

    /// Human-readable name used for debugging / logging.
    let name: String

    /// Confidence score (0–1) assigned to alerts produced by this rule.
    let score: Double

    /// The severity of alerts produced by this rule.
    let severity: SignalSeverity

    /// Evaluates the rule against a window of signals.
    ///
    /// - Parameter signals: All signals collected within the current correlation window.
    /// - Returns: A `ThreatAlert` if the rule matches, or `nil` otherwise.
    let evaluate: @Sendable ([ThreatSignal]) -> ThreatAlert?

    // MARK: - Standard Rule Set

    /// The hardcoded rules applied by `ThreatCorrelator` in Phase 1.
    static let standard: [CorrelationRule] = [
        criticalSystemAuditRule,
        systemHardeningRule,
        curlPipeShellRule,
        unsignedBinaryInTmpRule,
        reverseShellRule,
        unsignedLaunchAgentRule,
        missingPersistenceExecutableRule,
        sshKeysRule,
        shellProfileRule,
        unexpectedCaptureDeviceRule,
        lolbinRule,
        lolbinAdvancedRule,
        yaraMatchRule,
        parentChainRule,
        rawIpOutboundRule,
        multipleHighSignalsRule
    ]

    // MARK: - Rule Definitions

    /// Critical system configuration failure (SIP, FileVault, or Gatekeeper off).
    private static let criticalSystemAuditRule = CorrelationRule(
        name: "critical_system_audit",
        score: 0.9,
        severity: .critical
    ) { signals in
        let matches = signals.filter {
            $0.source == .systemAudit && $0.severity == .critical
        }
        guard let first = matches.first else { return nil }
        return ThreatAlert(
            score: 0.9,
            content: AlertContent(
                title: "Critical system security configuration issue",
                description: "A fundamental macOS security control (\(first.title)) is disabled. This significantly raises the risk of compromise.",
                severity: .critical,
                recommendedAction: first.description
            ),
            contributingSignals: matches
        )
    }

    /// Binary with a confirmed invalid signature running from a writable temporary directory.
    private static let unsignedBinaryInTmpRule = CorrelationRule(
        name: "unsigned_binary_in_tmp",
        score: 0.85,
        severity: .high
    ) { signals in
        let matches = signals.filter {
            $0.source == .process &&
            $0.severity == .high &&
            $0.metadata["reason"] == "invalid_temp_signature"
        }
        guard !matches.isEmpty else { return nil }
        let names = matches.compactMap { $0.processInfo?.name }.joined(separator: ", ")
        return ThreatAlert(
            score: 0.85,
            content: AlertContent(
                title: "Invalidly signed binary executing from temporary directory",
                description: "Process(es) '\(names)' have invalid code signatures and are running from writable temporary locations. This is stronger evidence than an ordinary unsigned development build.",
                severity: .high,
                recommendedAction: "Terminate the process and investigate the file at the reported path."
            ),
            contributingSignals: matches
        )
    }

    /// A detector-confirmed reverse-shell signal. Generic shell socket observations
    /// are deliberately excluded because SSH and developer tools use them normally.
    private static let reverseShellRule = CorrelationRule(
        name: "reverse_shell",
        score: 0.95,
        severity: .critical
    ) { signals in
        let reverseShellReasons: Set<String> = ["reverse_shell"]
        let matches = signals.filter {
            $0.source == .network &&
            reverseShellReasons.contains($0.metadata["reason"] ?? "")
        }
        guard !matches.isEmpty else { return nil }
        let processes = matches.compactMap {
            $0.metadata["process"] ?? $0.processInfo?.name
        }.joined(separator: ", ")
        return ThreatAlert(
            score: 0.95,
            content: AlertContent(
                title: "Potential reverse shell detected",
                description: "Shell interpreter(s) or netcat '\(processes)' have outbound ESTABLISHED network connections on non-standard ports. This is a strong indicator of a reverse shell.",
                severity: .critical,
                recommendedAction: "Kill the process immediately, block the remote IP at your firewall, and investigate how the binary was executed."
            ),
            contributingSignals: matches
        )
    }

    /// Unsigned LaunchAgent or LaunchDaemon executable.
    private static let unsignedLaunchAgentRule = CorrelationRule(
        name: "unsigned_launch_agent",
        score: 0.7,
        severity: .high
    ) { signals in
        let reasons: Set<String> = ["unsigned_launch_agent", "unsigned_launch_daemon"]
        let matches = signals.filter {
            $0.source == .persistence &&
            reasons.contains($0.metadata["reason"] ?? "")
        }
        guard !matches.isEmpty else { return nil }
        let names = matches.map { $0.title }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.7,
            content: AlertContent(
                title: "Unsigned persistence mechanism detected",
                description: "One or more launch agents/daemons reference unsigned executables: \(names). Malware commonly installs unsigned persistence items.",
                severity: .high,
                recommendedAction: "Inspect the plist file and its referenced executable. Remove if you do not recognise the software."
            ),
            contributingSignals: matches
        )
    }

    /// A launch item whose target disappeared is commonly stale software, but can
    /// also indicate incomplete cleanup or staged persistence. Keep it reviewable
    /// without presenting it as confirmed malware.
    private static let missingPersistenceExecutableRule = CorrelationRule(
        name: "missing_persistence_executable",
        score: 0.45,
        severity: .medium
    ) { signals in
        let matches = signals.filter {
            $0.source == .persistence &&
            $0.metadata["reason"] == "persist_executable_missing"
        }
        guard !matches.isEmpty else { return nil }
        return ThreatAlert(
            score: 0.45,
            content: AlertContent(
                title: "Startup item points to a missing file",
                description: "A startup configuration references a file that no longer exists. This is usually leftover app configuration, but it is worth reviewing.",
                severity: .medium,
                recommendedAction: "If you recognize the app and recently removed or updated it, remove the stale startup item. Otherwise, inspect its path and creation time."
            ),
            contributingSignals: matches
        )
    }

    /// Camera or microphone activity. Severity is evidence-based: known
    /// simulator runtime services are informational, signed/unknown processes
    /// require review, and invalid or unsigned processes are high severity.
    private static let unexpectedCaptureDeviceRule = CorrelationRule(
        name:     "unexpected_capture_device",
        score:    0.85,
        severity: .high
    ) { signals in
        let matches = signals.filter { $0.source == .avCapture }
        guard !matches.isEmpty else { return nil }
        let isInactive = matches.allSatisfy {
            $0.metadata["reason"] == "capture_device_inactive"
        }
        let devices   = matches.compactMap { $0.metadata["deviceName"] }.joined(separator: ", ")
        let processes = matches.compactMap { $0.metadata["process"]    }.joined(separator: ", ")
        let hasAuthoritativeAttribution = matches.allSatisfy {
            $0.metadata["attributionConfidence"] == "authoritative"
        }
        let isSimulatorActivity = matches.allSatisfy {
            guard let path = $0.processInfo?.path else { return false }
            return path.contains("/CoreSimulator/") || path.contains(".simruntime/")
        }
        let hasInvalidSignature = hasAuthoritativeAttribution && matches.contains {
            guard let signingStatus = $0.processInfo?.signingStatus else { return false }
            return signingStatus == .unsigned || signingStatus == .invalid
        }

        if isInactive {
            return ThreatAlert(
                score: 0.05,
                content: AlertContent(
                    title: "Camera or microphone became inactive",
                    description: "\(devices) stopped streaming.",
                    severity: .info,
                    recommendedAction: "No action is needed."
                ),
                contributingSignals: matches
            )
        }

        if isSimulatorActivity {
            return ThreatAlert(
                score: 0.2,
                content: AlertContent(
                    title: "Capture device used by iOS Simulator",
                    description: "\(devices) was used by \(processes) inside Xcode's iOS Simulator. "
                        + "Simulator services are ad-hoc signed by design; this is not evidence of malware.",
                    severity: .info,
                    recommendedAction: "No action is needed if you were using Xcode or Simulator. "
                        + "Otherwise, quit Simulator and confirm that the camera or microphone indicator turns off."
                ),
                contributingSignals: matches
            )
        }

        guard hasAuthoritativeAttribution else {
            return ThreatAlert(
                score: 0.15,
                content: AlertContent(
                    title: "Camera or microphone activity observed",
                    description: "\(devices) became active. Nick cannot reliably identify the app using it with the available macOS APIs.",
                    severity: .info,
                    recommendedAction: "No action is needed if this matches what you were doing. If it is unexpected, check the macOS privacy indicator and review permissions in System Settings → Privacy & Security."
                ),
                contributingSignals: matches
            )
        }

        let severity: SignalSeverity = hasInvalidSignature ? .high : .medium
        let score = hasInvalidSignature ? 0.85 : 0.55
        return ThreatAlert(
            score: score,
            content: AlertContent(
                title: "Camera or microphone activity needs review",
                description: "\(devices) became active and Nick attributed the activity to \(processes). "
                    + (hasInvalidSignature
                        ? "The attributed process does not have a valid code signature."
                        : "This can be normal and does not by itself prove malicious activity."),
                severity: severity,
                recommendedAction:
                    "If you expected this activity, keep the app. Otherwise, quit it and remove its " +
                    "Camera or Microphone permission in System Settings → Privacy & Security."
            ),
            contributingSignals: matches
        )
    }

    /// Shell interpreter piped from a concurrent download tool (curl|bash / wget|bash).
    private static let curlPipeShellRule = CorrelationRule(
        name: "curl_pipe_shell",
        score: 0.95,
        severity: .critical
    ) { signals in
        let matches = signals.filter {
            $0.source == .process &&
            ($0.metadata["reason"] == "curl_pipe_shell" ||
             $0.metadata["reason"] == "wget_pipe_shell" ||
             $0.metadata["reason"] == "download_pipe_interpreter")
        }
        guard !matches.isEmpty else { return nil }
        let details = matches.compactMap { s -> String? in
            guard let proc = s.processInfo else { return nil }
            let parent = s.metadata["parent"] ?? "unknown"
            return "'\(proc.name)' (parent: '\(parent)')"
        }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.95,
            content: AlertContent(
                title: "Download-to-shell pipe attack detected",
                description: "A shell process appeared concurrently with a download tool: \(details). The 'curl|bash' pattern is the most common initial-access vector for macOS malware.",
                severity: .critical,
                recommendedAction: "Terminate the shell process immediately. Audit recently created files and any processes spawned by the affected parent."
            ),
            contributingSignals: matches
        )
    }

    /// Shell interpreter spawned from a non-terminal, non-trusted parent (LOLBin pattern).
    private static let lolbinRule = CorrelationRule(
        name: "lolbin_execution",
        score: 0.65,
        severity: .medium
    ) { signals in
        let matches = signals.filter {
            $0.source == .process &&
            $0.metadata["reason"] == "lolbin"
        }
        guard !matches.isEmpty else { return nil }
        let details = matches.compactMap { s -> String? in
            guard let proc = s.processInfo else { return nil }
            let parent = s.metadata["parent"] ?? "unknown"
            return "'\(proc.name)' spawned by '\(parent)'"
        }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.65,
            content: AlertContent(
                title: "LOLBin execution detected",
                description: "Shell interpreter(s) spawned from a non-terminal parent: \(details). Malware uses this pattern to execute arbitrary commands without a visible terminal window.",
                severity: .medium,
                recommendedAction: "Identify the parent application and determine whether it has a legitimate reason to spawn a shell. Terminate if unexpected."
            ),
            contributingSignals: matches
        )
    }

    /// Advanced LOLBin technique: osascript shell, quarantine removal, base64 payload,
    /// launchctl from temp, crontab modification, mktemp execute. Emitted by LOLBinDetector
    /// but not caught by the basic lolbinRule (which only matches `reason == "lolbin"`).
    private static let lolbinAdvancedRule = CorrelationRule(
        name: "lolbin_advanced",
        score: 0.80,
        severity: .high
    ) { signals in
        let matchedReasons: Set<String> = [
            "osascript_shell", "quarantine_removal", "base64_payload",
            "launchctl_tmp", "crontab_modify", "mktemp_execute"
        ]
        let matches = signals.filter {
            $0.source == .process &&
            matchedReasons.contains($0.metadata["reason"] ?? "")
        }
        guard !matches.isEmpty else { return nil }
        let details = matches.compactMap { s -> String? in
            let reason = s.metadata["reason"] ?? "unknown"
            let name = s.processInfo?.name ?? "unknown"
            return "'\(name)' (\(reason))"
        }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.80,
            content: AlertContent(
                title: "Advanced LOLBin technique detected",
                description: "Suspicious system-tool abuse pattern(s): \(details). These techniques are used for post-exploitation, persistence installation, and detection evasion.",
                severity: .high,
                recommendedAction: "Investigate each flagged process and its arguments. Terminate unexpected activity and audit recently modified persistence items."
            ),
            contributingSignals: matches
        )
    }

    /// YARA rule match on a file — emitted by FileSystemWatcher or DeepScanner.
    /// No source filter beyond `.yara` so both real-time FSEvents and manual deep scans are covered.
    private static let yaraMatchRule = CorrelationRule(
        name: "yara_match",
        score: 0.90,
        severity: .high
    ) { signals in
        let matches = signals.filter { $0.source == .yara }
        guard !matches.isEmpty else { return nil }
        let ruleNames = matches.compactMap { $0.metadata["yaraRules"] }.joined(separator: ", ")
        let paths = matches.compactMap { $0.fileInfo?.path }.joined(separator: "; ")
        let authors = Set(
            matches.flatMap { ($0.metadata["yaraAuthors"] ?? "").components(separatedBy: ", ") }
                .filter { !$0.isEmpty }
        ).sorted().joined(separator: ", ")
        let attribution = authors.isEmpty ? "" : " Rule author(s): \(authors)."
        return ThreatAlert(
            score: 0.90,
            content: AlertContent(
                title: "YARA threat signature matched",
                description: "YARA rule(s) [\(ruleNames.isEmpty ? "unknown" : ruleNames)] matched \(matches.count) file(s). Paths: \(paths.isEmpty ? "unknown" : paths).\(attribution)",
                severity: .high,
                recommendedAction: "Examine the matched files immediately. Quarantine or delete files that cannot be explained by installed software."
            ),
            contributingSignals: matches
        )
    }

    /// Three or more related medium-severity signals for the same process or file.
    private static let multipleHighSignalsRule = CorrelationRule(
        name: "multiple_medium_signals",
        score: 0.75,
        severity: .high
    ) { signals in
        let candidates = signals.filter { $0.severity >= .medium }
        let grouped = Dictionary(grouping: candidates) { signal -> String in
            if let process = signal.processInfo { return "process:\(process.pid):\(process.path)" }
            if let file = signal.fileInfo { return "file:\(file.sha256Hash ?? file.path)" }
            if let network = signal.networkInfo { return "network-process:\(network.pid)" }
            return "isolated:\(signal.id)"
        }
        guard let related = grouped.values
            .filter({ $0.count >= 3 && Set($0.compactMap { $0.metadata["reason"] }).count >= 2 })
            .max(by: { $0.count < $1.count }) else { return nil }
        let sources = Set(related.map { $0.source.rawValue }).sorted().joined(separator: ", ")
        return ThreatAlert(
            score: 0.75,
            content: AlertContent(
                title: "Multiple related threat indicators",
                description: "\(related.count) related signals were observed for the same process or file across: \(sources). This may indicate coordinated activity.",
                severity: .high,
                recommendedAction: "Review the related evidence and investigate the affected process or file."
            ),
            contributingSignals: Array(related)
        )
    }

    /// Shell startup/profile file modified — common persistence and privilege-escalation vector.
    /// Matches signals emitted by `FileSystemWatcher` with `reason == "shell_profile_modified"`.
    private static let shellProfileRule = CorrelationRule(
        name: "shell_profile_modified",
        score: 0.55,
        severity: .medium
    ) { signals in
        let matches = signals.filter {
            $0.source == .persistence &&
            $0.metadata["reason"] == "shell_profile_modified"
        }
        guard !matches.isEmpty else { return nil }
        let paths = matches.compactMap { $0.metadata["path"] }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.55,
            content: AlertContent(
                title: "Shell profile modified",
                description: "A shell startup file changed: \(paths). This is common during development and tool installation, but it can also establish persistence.",
                severity: .medium,
                recommendedAction: "Review the recent lines and the application or command that made the change. Remove only entries you do not recognize."
            ),
            contributingSignals: matches
        )
    }

    /// SSH `authorized_keys` modified — allows attacker persistent key-based access.
    /// Matches signals emitted by `FileSystemWatcher` with `reason == "ssh_keys_modified"`.
    private static let sshKeysRule = CorrelationRule(
        name: "ssh_keys_modified",
        score: 0.75,
        severity: .high
    ) { signals in
        let matches = signals.filter {
            $0.source == .persistence &&
            $0.metadata["reason"] == "ssh_keys_modified"
        }
        guard !matches.isEmpty else { return nil }
        let paths = matches.compactMap { $0.metadata["path"] }.joined(separator: "; ")
        return ThreatAlert(
            score: 0.75,
            content: AlertContent(
                title: "SSH authorized_keys modified",
                description: "The SSH authorized keys file was written: \(paths). Adding a public key here grants persistent, password-free remote access.",
                severity: .high,
                recommendedAction: "Review ~/.ssh/authorized_keys immediately. Remove any unrecognised public keys and audit recent SSH login attempts in /var/log/system.log."
            ),
            contributingSignals: matches
        )
    }

    /// Suspicious process parent-child relationship — browser/office/PDF app spawning a shell,
    /// or an app spawning a downloader, or deep shell nesting (4+ levels).
    /// Emitted by `ParentChainAnalyzer` with reasons: `browser_to_shell`, `office_to_shell`,
    /// `pdf_to_shell`, `app_to_downloader`, `deep_shell_nesting`.
    private static let parentChainRule = CorrelationRule(
        name: "suspicious_parent_chain",
        score: 0.75,
        severity: .high
    ) { signals in
        let parentChainReasons: Set<String> = [
            "browser_to_shell", "office_to_shell", "pdf_to_shell",
            "app_to_downloader", "deep_shell_nesting"
        ]
        let matches = signals.filter {
            $0.source == .process &&
            parentChainReasons.contains($0.metadata["reason"] ?? "")
        }
        guard !matches.isEmpty else { return nil }
        let hasExploitLikeParent = matches.contains {
            ["browser_to_shell", "office_to_shell", "pdf_to_shell"].contains($0.metadata["reason"] ?? "")
        }
        let downloaderMatches = matches.filter { $0.metadata["reason"] == "app_to_downloader" }
        let otherMatches = matches.filter { $0.metadata["reason"] != "app_to_downloader" }
        let downloaderEscalated = downloaderMatches.contains { downloader in
            signals.contains { followOn in
                isDownloaderFollowOn(followOn, downloader: downloader)
            }
        }
        let standaloneDownloader = otherMatches.isEmpty && !downloaderEscalated
        let processNames = matches.compactMap { $0.processInfo?.name }.joined(separator: ", ")
        return ThreatAlert(
            score: standaloneDownloader ? 0.10 : (hasExploitLikeParent ? 0.80 : 0.65),
            content: AlertContent(
                title: "Suspicious process chain detected",
                description: standaloneDownloader
                    ? "Process '\(processNames)' started a downloader. Nick recorded it silently and found no related execution or persistence behavior."
                    : "Process(es) '\(processNames)' exhibit a suspicious parent-child relationship with related risky behavior.",
                severity: standaloneDownloader ? .info : (hasExploitLikeParent ? .high : .medium),
                recommendedAction: standaloneDownloader
                    ? "No action is required unless you do not recognise the download."
                    : "Investigate the parent application and related downloaded output."
            ),
            contributingSignals: standaloneDownloader ? downloaderMatches : matches + signals.filter { followOn in
                downloaderMatches.contains { downloader in
                    isDownloaderFollowOn(followOn, downloader: downloader)
                }
            }
        )
    }

    private static func isDownloaderFollowOn(_ signal: ThreatSignal, downloader: ThreatSignal) -> Bool {
        guard signal.id != downloader.id else { return false }
        // A downloader directly launching a credential reader is stronger
        // evidence than two tools sharing an editor or Terminal parent.
        if let reason = signal.metadata["rule"] ?? signal.metadata["reason"],
           ["credential_store_access", "keychain_store_transfer"].contains(reason) {
            guard signal.source == .endpointSecurity, signal.metadata["ruleTier"] == "protected",
                  let parent = downloader.processInfo, let child = signal.processInfo,
                  parent.pid > 1, child.pid != parent.pid, child.parentPID == parent.pid,
                  child.parentName == nil || child.parentName == parent.name else { return false }
            return (0...30).contains(signal.timestamp.timeIntervalSince(downloader.timestamp))
        }
        let sameLineage: Bool = {
            guard let downloaderProcess = downloader.processInfo, let process = signal.processInfo else { return false }
            return process.pid == downloaderProcess.pid
                || process.parentPID == downloaderProcess.pid
                || process.pid == downloaderProcess.parentPID
                || process.parentPID == downloaderProcess.parentPID
        }()
        guard sameLineage else { return false }
        let reason = EvidenceRulePolicy.ruleID(for: signal).lowercased()
        let path = (signal.fileInfo?.path ?? signal.metadata["path"] ?? "").lowercased()
        let riskyReason = reason.contains("quarantine") || reason.contains("execute")
            || reason.contains("download_pipe") || reason.contains("decoded_payload")
            || reason.contains("shell_profile") || reason.contains("persistence")
        let madeExecutable = signal.metadata["madeExecutable"] == "true"
            || signal.metadata["modeChange"]?.contains("+x") == true
        let persistencePath = path.contains("/launchagents/") || path.contains("/launchdaemons/")
            || path.hasSuffix("/.zshrc") || path.hasSuffix("/.zprofile")
            || path.hasSuffix("/.bashrc") || path.hasSuffix("/.profile")
        return riskyReason || madeExecutable || persistencePath
    }

    /// Socket enumeration exposes an IP endpoint, not the application's DNS history.
    /// Keep the legacy rule key for evidence compatibility, with informational delivery.
    private static let rawIpOutboundRule = CorrelationRule(
        name: "raw_ip_outbound",
        score: 0.10,
        severity: .info
    ) { signals in
        let matches = signals.filter {
            $0.source == .network &&
            $0.metadata["reason"] == "raw_ip_outbound"
        }
        guard !matches.isEmpty else { return nil }
        let processNames = Array(Set(matches.compactMap { signal -> String? in
            let name = signal.processInfo?.name ?? signal.networkInfo?.processName
                ?? signal.metadata["process"]
            return name?.isEmpty == false ? name : nil
        })).sorted().joined(separator: ", ")
        let ips = Array(Set(matches.compactMap { $0.networkInfo?.remoteAddress })).sorted().joined(separator: ", ")
        return ThreatAlert(
            score: 0.10,
            content: AlertContent(
                title: "Outbound connection observed",
                description: "\(processNames.isEmpty ? "A process" : processNames) connected to \(ips.isEmpty ? "a remote endpoint" : ips). Nick observed the numeric socket address; whether the app used DNS is unknown. This connection alone is not evidence of a threat.",
                severity: .info,
                recommendedAction: "No action is needed for this observation alone. Review any separate warning about the process or destination."
            ),
            contributingSignals: matches
        )
    }

    /// Non-critical system hardening check failed or warned (firewall, stealth mode, remote login).
    /// Complements `criticalSystemAuditRule` which covers only SIP/FileVault/Gatekeeper.
    private static let systemHardeningRule = CorrelationRule(
        name: "system_hardening",
        score: 0.50,
        severity: .medium
    ) { signals in
        let hardeningChecks: Set<String> = ["firewall", "firewallStealth", "remoteLogin", "automaticUpdates", "xprotect"]
        let matches = signals.filter {
            $0.source == .systemAudit &&
            $0.severity >= .medium &&
            hardeningChecks.contains($0.metadata["check"] ?? "")
        }
        guard !matches.isEmpty else { return nil }
        if matches.allSatisfy({ $0.metadata["check"] == "xprotect" }) {
            return ThreatAlert(score: 0.50,
                content: AlertContent(title: "XProtect update available",
                    description: matches[0].description, severity: .medium,
                    recommendedAction: "Open System Settings → General → Software Update. Check that Install system data files and security updates is enabled."),
                contributingSignals: matches)
        }
        let checks = matches.compactMap { $0.metadata["check"] }.joined(separator: ", ")
        return ThreatAlert(
            score: 0.50,
            content: AlertContent(
                title: "System hardening misconfiguration",
                description: "Non-critical security controls are not at their recommended settings: \(checks). While not an immediate compromise indicator, these weaken your defence-in-depth posture.",
                severity: .medium,
                recommendedAction: "Open System Settings → Privacy & Security and follow the recommendations in the System Audit tab to restore the expected configuration."
            ),
            contributingSignals: matches
        )
    }
}
