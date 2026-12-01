// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - LOLBinDetector

/// Detects living-off-the-land binary (LOLBin) abuse patterns.
///
/// LOLBins are legitimate system tools that attackers abuse to execute
/// malicious commands without dropping a custom binary — helping them
/// blend in with normal system activity. This detector focuses on the
/// most commonly abused macOS binaries and argument patterns.
///
/// **Detection patterns:**
/// - Shell piped from `curl`/`wget` download (`curl ... | bash`, `curl ... | sh`)
/// - `osascript` executing shell commands via `do shell script`
/// - `xattr -d com.apple.quarantine` (quarantine attribute removal)
/// - `python`/`ruby`/`perl` executing base64-decoded payloads
/// - `launchctl load` of a user-writable path (persistence via LOLBin)
///
/// Signals are suppressed for processes whose parent is in `TrustedProcessList`.
enum LOLBinDetector {

    // MARK: - LOLBin Signatures

    private struct Signature {
        let processName: String
        let argumentPattern: String   // substring match against joined argv
        let title: String
        let severity: SignalSeverity
        let reason: String
    }

    private static let signatures: [Signature] = [
        // curl/wget piped to a shell — classic drive-by download
        Signature(
            processName: "bash",
            argumentPattern: "curl",
            title: "Shell executed from curl download",
            severity: .critical,
            reason: "curl_pipe_shell"
        ),
        Signature(
            processName: "sh",
            argumentPattern: "curl",
            title: "Shell executed from curl download",
            severity: .critical,
            reason: "curl_pipe_shell"
        ),
        Signature(
            processName: "bash",
            argumentPattern: "wget",
            title: "Shell executed from wget download",
            severity: .critical,
            reason: "wget_pipe_shell"
        ),
        Signature(
            processName: "sh",
            argumentPattern: "wget",
            title: "Shell executed from wget download",
            severity: .critical,
            reason: "wget_pipe_shell"
        ),
        // osascript executing shell commands
        Signature(
            processName: "osascript",
            argumentPattern: "do shell script",
            title: "osascript executing shell command",
            severity: .high,
            reason: "osascript_shell"
        ),
        Signature(
            processName: "osascript",
            argumentPattern: "shell script",
            title: "osascript executing shell command",
            severity: .high,
            reason: "osascript_shell"
        ),
        // Quarantine attribute removal — common in post-exploitation
        Signature(
            processName: "xattr",
            argumentPattern: "com.apple.quarantine",
            title: "Quarantine attribute removal",
            severity: .high,
            reason: "quarantine_removal"
        ),
        // Base64-decoded payload execution
        Signature(
            processName: "python3",
            argumentPattern: "base64",
            title: "Python executing base64-encoded payload",
            severity: .high,
            reason: "base64_payload"
        ),
        Signature(
            processName: "python",
            argumentPattern: "base64",
            title: "Python executing base64-encoded payload",
            severity: .high,
            reason: "base64_payload"
        ),
        Signature(
            processName: "ruby",
            argumentPattern: "base64",
            title: "Ruby executing base64-encoded payload",
            severity: .high,
            reason: "base64_payload"
        ),
        Signature(
            processName: "perl",
            argumentPattern: "base64",
            title: "Perl executing base64-encoded payload",
            severity: .high,
            reason: "base64_payload"
        ),
        // launchctl loading from writable locations
        Signature(
            processName: "launchctl",
            argumentPattern: "/tmp/",
            title: "Temporary-directory launch agent load",
            severity: .critical,
            reason: "launchctl_tmp"
        ),
        Signature(
            processName: "launchctl",
            argumentPattern: "/var/folders/",
            title: "Temporary-directory launch agent load",
            severity: .critical,
            reason: "launchctl_tmp"
        ),
        // crontab modification
        Signature(
            processName: "crontab",
            argumentPattern: "-",
            title: "crontab modification",
            severity: .medium,
            reason: "crontab_modify"
        ),
        // mktemp + execute pattern
        Signature(
            processName: "bash",
            argumentPattern: "mktemp",
            title: "Shell creating and executing temp file",
            severity: .medium,
            reason: "mktemp_execute"
        ),
    ]

    /// Applies the command semantics that a substring alone cannot prove.
    /// This keeps read-only administration and ordinary development commands
    /// from becoming high-severity LOLBin alerts.
    private static func isSpecificMatch(
        reason: String,
        arguments: [String],
        command: String
    ) -> Bool {
        let lower = command.lowercased()
        switch reason {
        case "curl_pipe_shell", "wget_pipe_shell", "download_pipe_interpreter":
            return lower.contains("|") && lower.range(
                of: #"\b(bash|zsh|sh|ksh|csh|fish|dash)\b"#,
                options: .regularExpression
            ) != nil
        case "quarantine_removal":
            return arguments.contains("-d") || arguments.contains("-c")
        case "base64_payload":
            let executionTerms = ["exec(", "eval(", "system(", "popen(", "`"]
            let decodeTerms = ["b64decode", "decode64", "base64"]
            return executionTerms.contains { lower.contains($0) }
                && decodeTerms.contains { lower.contains($0) }
        case "launchctl_tmp":
            let modifyingCommands: Set<String> = ["load", "bootstrap", "submit"]
            return !modifyingCommands.isDisjoint(with: arguments.map { $0.lowercased() })
        case "crontab_modify":
            return arguments.contains("-e") || arguments.contains("-r") || arguments == ["-"]
        case "mktemp_execute":
            return LOLBinExecutionPolicy.hasTemporaryPayloadExecution(arguments: arguments)
        default:
            return true
        }
    }

    // MARK: - Public API

    /// Evaluates a process for LOLBin abuse patterns.
    ///
    /// Checks the process name and command-line arguments against known
    /// LOLBin signatures. Parent process context is used to reduce false
    /// positives. Trust is applied later by correlation and never prevents collection
    /// of strong evidence from a potentially compromised signed application.
    ///
    /// - Parameters:
    ///   - proc: The process to evaluate.
    ///   - parentName: Name of the parent process, if known.
    ///   - trustedProcessList: Allowlist used to suppress FPs.
    /// - Returns: A `ThreatSignal` if a LOLBin pattern is detected, otherwise `nil`.
    static func evaluate(
        _ proc: NickProcessInfo,
        parentName: String?,
        trustedProcessList: TrustedProcessList = TrustedProcessList(),
        signingResolver: (String) -> SigningStatus = { SignatureValidator.shared.evaluate(binaryPath: $0) }
    ) -> ThreatSignal? {
        // Download-to-shell findings require the shared policy's concrete
        // command evidence. Do not fall back to substring matching here: the
        // scanner and the Endpoint Security exec path must classify the same
        // argv in exactly the same way.
        if let finding = LOLBinExecutionPolicy.finding(
            executablePath: proc.path,
            arguments: proc.arguments
        ), finding.reason == "curl_pipe_shell"
            || finding.reason == "wget_pipe_shell"
            || finding.reason == "download_pipe_interpreter" {
            let evidenceProcess = resolvedSigningEvidence(for: proc, resolver: signingResolver)
            var metadata = [
                "reason": finding.reason,
                "detector": "LOLBinDetector",
                "matched_pattern": "download_to_shell"
            ]
            if let matchedCommand = finding.matchedCommand {
                metadata["matchedCommand"] = matchedCommand
            }
            return ThreatSignal(
                source: .process,
                severity: .critical,
                title: finding.title,
                description: "Nick saw a shell run a command that sends downloaded content directly to a shell interpreter. Parent: '\(parentName ?? "unknown")'.",
                context: ThreatSignalContext(
                    processInfo: evidenceProcess,
                    metadata: metadata
                )
            )
        }

        // Inspect the actual argv captured from KERN_PROCARGS2. A parent process name alone is not evidence that a download was piped to a shell.
        let argv = ([proc.path, proc.name] + proc.arguments).joined(separator: " ")

        for sig in signatures {
            // These signatures are retained for compatibility documentation,
            // but detection is handled exclusively by the evidence-requiring
            // shared policy above.
            guard sig.reason != "curl_pipe_shell",
                  sig.reason != "wget_pipe_shell",
                  sig.reason != "download_pipe_interpreter" else { continue }
            guard proc.name.lowercased() == sig.processName.lowercased() else { continue }
            guard argv.lowercased().contains(sig.argumentPattern.lowercased()) else { continue }
            guard isSpecificMatch(reason: sig.reason, arguments: proc.arguments, command: argv) else { continue }

            let evidenceProcess = resolvedSigningEvidence(for: proc, resolver: signingResolver)
            return ThreatSignal(
                source: .process,
                severity: sig.severity,
                title: sig.title,
                description: "'\(proc.name)' (PID \(proc.pid)) matches LOLBin pattern '\(sig.argumentPattern)'. Parent: '\(parentName ?? "unknown")'.",
                context: ThreatSignalContext(
                    processInfo: evidenceProcess,
                    metadata: [
                        "reason": sig.reason,
                        "detector": "LOLBinDetector",
                        "matched_pattern": sig.argumentPattern
                    ]
                )
            )
        }

        return nil
    }

    private static func resolvedSigningEvidence(
        for process: NickProcessInfo,
        resolver: (String) -> SigningStatus
    ) -> NickProcessInfo {
        guard process.signingStatus == .pending || process.signingStatus == .unknown,
              !process.path.isEmpty else { return process }
        return NickProcessInfo(
            pid: process.pid,
            path: process.path,
            name: process.name,
            parentPID: process.parentPID,
            parentName: process.parentName,
            signingStatus: resolver(process.path),
            metadata: ProcessMetadata(
                user: process.user,
                startTime: process.startTime,
                instance: process.instance,
                arguments: process.arguments
            )
        )
    }

    /// Evaluates a list of processes for LOLBin patterns.
    ///
    /// Builds a PID→name map for parent resolution, then calls `evaluate(_:parentName:trustedProcessList:)`
    /// for each process. Trust is handled after signal collection.
    ///
    /// - Parameters:
    ///   - processes: All currently running processes.
    ///   - trustedProcessList: Allowlist of process names to suppress.
    /// - Returns: All LOLBin signals found.
    static func signals(
        from processes: [NickProcessInfo],
        trustedProcessList: TrustedProcessList = TrustedProcessList()
    ) -> [ThreatSignal] {
        let pidToName = Dictionary(uniqueKeysWithValues: processes.map { ($0.pid, $0.name) })
        var results: [ThreatSignal] = []

        for proc in processes {
            // Fall back to the stored parentName field when the parent PID
            // is not present in the current snapshot (e.g. parent already exited).
            let storedParent = proc.parentName.flatMap { $0.isEmpty ? nil : $0 }
            let parentName = pidToName[proc.parentPID] ?? storedParent
            if let signal = evaluate(proc, parentName: parentName, trustedProcessList: trustedProcessList) {
                results.append(signal)
            }
        }

        return results
    }
}
