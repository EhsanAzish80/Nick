// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - UserFacingAlertBuilder

/// Translates technical `ThreatAlert` values into consumer-friendly
/// `UserFacingAlert` values with plain-language headlines and explanations.
///
/// Uses a pattern-matching lookup table for common threat types, then falls
/// back to a generic template. Network summaries name the observed destination.
/// PIDs, file paths and hashes stay in `technicalDetail`.
///
/// Thread-safe and stateless — safe to call from any queue.
final class UserFacingAlertBuilder: Sendable {

    static let shared = UserFacingAlertBuilder()

    // MARK: - Public API

    /// Builds a `UserFacingAlert` from a correlated `ThreatAlert`.
    func build(from alert: ThreatAlert) -> UserFacingAlert {
        let pattern = detectPattern(from: alert)
        let actions = pattern.actions.filter {
            $0 != .quarantine || alert.remediableFilePath != nil
        }

        return UserFacingAlert(
            id:              alert.id,
            headline:        pattern.headline,
            explanation:     pattern.explanation,
            assessment:      pattern.assessment,
            recommendedAction: pattern.recommendedAction,
            severity:        pattern.severity ?? mapSeverity(alert.severity),
            actions:         actions,
            technicalDetail: alert,
            timestamp:       alert.timestamp
        )
    }

    // MARK: - Pattern Detection

    private struct AlertPattern {
        let headline: String
        let explanation: String
        let assessment: String
        let recommendedAction: String
        let severity: UserFacingAlert.AlertSeverity?
        let actions: [UserFacingAlert.AlertAction]

        init(
            headline: String,
            explanation: String,
            assessment: String,
            recommendedAction: String,
            severity: UserFacingAlert.AlertSeverity? = nil,
            actions: [UserFacingAlert.AlertAction]
        ) {
            self.headline = headline
            self.explanation = explanation
            self.assessment = assessment
            self.recommendedAction = recommendedAction
            self.severity = severity
            self.actions = actions
        }
    }

    private func detectPattern(from alert: ThreatAlert) -> AlertPattern {
        let signals   = alert.contributingSignals
        if let first = signals.first, signals.allSatisfy(EvidenceRulePolicy.isMailHeuristicReview) {
            return AlertPattern(
                headline: "Suspicious email attachment",
                explanation: first.description,
                assessment: "Attachment needs review",
                recommendedAction: "Check the sender and the attachment before opening it.",
                severity: .warning, actions: [.showDetails]
            )
        }
        if alert.isLegacyXProtectAgeOnly {
            return AlertPattern(headline: alert.presentationTitle,
                explanation: alert.presentationExplanation, assessment: "Earlier assessment corrected",
                recommendedAction: alert.presentationRecommendedAction,
                severity: .safe, actions: [.showDetails, .dismiss])
        }
        if !signals.isEmpty && signals.allSatisfy({ $0.source == .systemAudit }) {
            return AlertPattern(headline: alert.title, explanation: alert.description,
                assessment: "System setting needs review", recommendedAction: alert.recommendedAction,
                actions: [.showDetails, .dismiss])
        }
        if alert.isCredentialObservationPressureOnly {
            return AlertPattern(
                headline: alert.title,
                explanation: ThreatAlert.observationPressureDescription,
                assessment: "Some observations were not analyzed",
                recommendedAction: ThreatAlert.observationPressureAction,
                severity: .warning, actions: [.showDetails, .dismiss]
            )
        }
        if let continuity = signals.first(where: {
            $0.metadata["threatFamily"] == "protection-continuity"
                || $0.metadata["reason"] == "protection_continuity"
        }) {
            let gap = continuity.metadata["unobservedWindow"] != "false"
            return AlertPattern(
                headline: alert.title,
                explanation: continuity.metadata["continuityCause"] ?? continuity.description,
                assessment: gap ? "Protection interruption recorded" : "Protection status recorded",
                recommendedAction: gap
                    ? "Protection has reconnected. Review the recorded interval if the interruption was unexpected."
                    : "Protection has reconnected. No action is needed for an expected restart.",
                severity: gap ? .warning : .safe,
                actions: [.showDetails, .dismiss]
            )
        }
        let monitors  = Set(signals.map(\.source))
        let features  = Set(signals.compactMap(\.processInfo).flatMap { (p: NickProcessInfo) -> [String] in
            var flags: [String] = []
            if p.signingStatus == .unsigned || p.signingStatus == .invalid { flags.append("unsigned") }
            let shellNames: Set<String> = ["bash", "sh", "zsh", "fish", "tcsh", "csh", "dash", "ksh"]
            if shellNames.contains(p.name) || shellNames.contains((p.path as NSString).lastPathComponent) { flags.append("shell") }
            if p.path.hasPrefix("/tmp") || p.path.hasPrefix("/private/tmp") { flags.append("tmp") }
            return flags
        })
        let hasNetwork     = monitors.contains(.network)
        let hasPersistence = monitors.contains(.persistence)
        let hasYARA        = monitors.contains(.yara)
        let hasFilesystem  = monitors.contains(.filesystem)
        let hasCapture     = monitors.contains(.avCapture)
        let title          = alert.title.lowercased()
        let firstProcess   = signals.compactMap(\.processInfo).first
        let processName    = firstProcess?.name ?? signals.compactMap { $0.metadata["process"] }.first
        let displayProcess = userReadableProcessName(processName)
        let parentName     = firstProcess?.parentName.flatMap(userReadableProcessName)
        let protectedCommandReasons: Set<String> = [
            "download_chmod_execute",
            "curl_pipe_shell", "wget_pipe_shell", "download_pipe_interpreter",
            "decoded_payload_interpreter", "osascript_shell", "quarantine_removal",
            "base64_payload", "encoded_payload", "launchctl_tmp",
            "cron_modification", "crontab_modify", "mktemp_execute"
        ]
        let hasProtectedCommandEvidence = signals.contains {
            protectedCommandReasons.contains($0.metadata["reason"] ?? "")
        }
        let hasFileIntegrityEvidence = signals.contains {
            $0.metadata["rule"] == "file_integrity_monitor" || $0.metadata["fimStatus"] != nil
        }
        let isDeveloperWorkflow = !hasProtectedCommandEvidence
            && !hasFileIntegrityEvidence
            && signals.contains(where: isDeveloperWorkflowSignal)

        // Alerts persisted by an older development build can include Nick's own
        // unsigned Xcode products. They are build artifacts, not user threats.
        // This is deliberately narrow: an arbitrary executable named "Nick"
        // outside our known build roots is not trusted.
        if signals.contains(where: isNickDevelopmentArtifact) {
            return AlertPattern(
                headline: "Nick development build activity",
                explanation: "Nick scanned one of its own temporary Xcode build files. This is developer activity, not evidence of malware on your Mac.",
                assessment: "Safe developer activity",
                recommendedAction: "No action is needed. You can hide this alert.",
                severity: .safe,
                actions: [.showDetails, .dismiss]
            )
        }

        if signals.contains(where: { $0.metadata["remediationStatus"] == "quarantine-failed" }) {
            let legacyReason = signals.compactMap { $0.metadata["remediationFailureReason"] }
                .first(where: { !$0.isEmpty })
            let status = signals.compactMap { $0.metadata["remediationStatusLine"] }
                .first(where: { !$0.isEmpty }) ?? legacyReason.map { "Quarantine failed — \($0)" } ?? "Quarantine failed"
            let guidance = signals.compactMap { $0.metadata["remediationGuidance"] }
                .first(where: { !$0.isEmpty }) ?? alert.recommendedAction
            return AlertPattern(
                headline: alert.title,
                explanation: "\(status). The file is still present at its original location.",
                assessment: "Needs your attention",
                recommendedAction: guidance,
                severity: .critical,
                actions: [.quarantine, .showDetails]
            )
        }

        if title.contains("eicar") {
            return AlertPattern(
                headline: "EICAR test file",
                explanation: "This file matches the standard harmless EICAR antivirus test signature.",
                assessment: "Test detection",
                recommendedAction: "Use it only to verify security software, then remove or quarantine it.",
                severity: .warning,
                actions: [.quarantine, .showDetails, .dismiss]
            )
        }

        if let executable = signals.first(where: {
            $0.metadata["reason"] == "quarantine_executable"
        }) {
            let actor = userReadableProcessName(executable.processInfo?.name) ?? "An untrusted executable"
            return AlertPattern(
                headline: "Ran quarantined, untrusted code",
                explanation: "\(actor) was launched with macOS quarantine provenance and no validated Developer ID identity.",
                assessment: "Needs your review",
                recommendedAction: "Keep it only if you intentionally downloaded and ran this file.",
                severity: executable.metadata["signalSeverity"] == "high" ? .critical : .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        if let cron = signals.first(where: {
            ["cron_modification", "crontab_modify"].contains($0.metadata["reason"] ?? "")
        }) {
            let actor = userReadableProcessName(cron.processInfo?.name) ?? "an unknown process"
            let app = cron.metadata["responsibleAppName"] ?? "Unknown app"
            return AlertPattern(
                headline: "Added a cron job (\(actor), via \(app))",
                explanation: "\(actor) changed the user's scheduled cron jobs, attributed to \(app). Cron jobs can run commands automatically on a schedule.",
                assessment: "Needs your review",
                recommendedAction: "Review the crontab and remove the entry if you did not expect it.",
                actions: [.showDetails, .dismiss]
            )
        }

        if let tcc = signals.first(where: {
            $0.metadata["appleEvent"] == "tcc-permission-modified"
        }) {
            let app = tcc.metadata["affectedAppName"]
                ?? tcc.metadata["appBundleID"]
                ?? "Unknown app"
            let service = Self.friendlyTCCService(tcc.metadata["service"])
            let serviceAccess = service.hasSuffix("Access") ? service : "\(service) access"
            let revoked = tcc.metadata["changeType"] == "revoked"
            let nickLostPermission = tcc.metadata["nickPermissionLost"] == "true"
            return AlertPattern(
                headline: nickLostPermission
                    ? "Nick lost \(serviceAccess)"
                    : "\(service) permission \(revoked ? "revoked from" : "granted to") \(app)",
                explanation: nickLostPermission
                    ? "macOS revoked Nick's \(serviceAccess). Protection that depends on this permission may be unavailable until it is restored."
                    : "macOS \(revoked ? "revoked" : "granted") \(service) access for \(app).",
                assessment: nickLostPermission ? "Protection degraded" : "Privacy permission changed",
                recommendedAction: nickLostPermission
                    ? "Open System Settings and restore Nick's \(serviceAccess)."
                    : "No action is needed if you expected this change.",
                severity: nickLostPermission ? .critical : .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        if let tamper = signals.first(where: {
            $0.metadata["reason"] == "endpoint_tamper_observed"
        }) {
            let recordedOperation = tamper.metadata["tamperOperation"]
            let operation = Self.userFacingTamperOperation(recordedOperation)
            let actor = userReadableProcessName(tamper.processInfo?.name) ?? "an unknown process"
            let outcomeRecorded = tamper.metadata["tamperDisposition"] == "blocked"
            let blockedByMacOS = tamper.metadata["tamperDisposition"] == "blocked-by-macos"
            return AlertPattern(
                headline: blockedByMacOS
                    ? "macOS blocked an attempt to \(operation) Nick"
                    : outcomeRecorded
                    ? "Nick blocked an attempt to \(operation) its files (\(actor))"
                    : "Tamper attempt — outcome not recorded",
                explanation: blockedByMacOS
                    ? "\(actor) attempted the \(operation) operation, and macOS refused it before Nick's protected components changed."
                    : outcomeRecorded
                    ? "Nick refused the \(operation) operation by \(actor) before it could change the protected target."
                    : "An older Nick build recorded a protected-path tamper attempt by \(actor), but did not store whether the operation was blocked or allowed.",
                assessment: (outcomeRecorded || blockedByMacOS) ? "Blocked" : "Protected evidence",
                recommendedAction: (outcomeRecorded || blockedByMacOS)
                    ? "No file change was allowed. Review the actor and operation if you did not run them."
                    : "Review the actor and target. Nick has kept this record visible because the older event did not include its outcome.",
                severity: .critical,
                actions: [.showDetails]
            )
        }

        if let launchItem = signals.first(where: {
            $0.metadata["appleEvent"] == "background-item-added"
        }) {
            let path = launchItem.metadata["persistencePath"]
                ?? launchItem.metadata["itemURL"]
                ?? launchItem.fileInfo?.path
                ?? "an unknown launch-item path"
            let label = launchItem.metadata["launchItemLabel"]
                ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            let isDaemon = path.lowercased().contains("/library/launchdaemons/")
            let itemKind = isDaemon ? "launch daemon" : "launch agent"
            let fimWriter = signals.first(where: { $0.metadata["fimStatus"] != nil })
            let btmActor = userReadableProcessName(launchItem.metadata["instigatorName"])
                ?? userReadableProcessName(launchItem.processInfo?.name)
            let btmIsSystemService = ["smd", "launchd", "backgroundtaskmanagementagent"]
                .contains(btmActor?.lowercased() ?? "")
            let actor = (btmIsSystemService
                ? userReadableProcessName(fimWriter?.processInfo?.name ?? fimWriter?.metadata["fimWriterName"])
                : nil)
                ?? btmActor
                ?? "Unknown actor"
            let app = (btmIsSystemService ? fimWriter?.metadata["responsibleAppName"] : nil)
                ?? launchItem.metadata["responsibleAppName"]
                ?? launchItem.metadata["btmAppName"]
                ?? "Unknown app"
            return AlertPattern(
                headline: "Added a \(itemKind): \(label) (\(actor), via \(app))",
                explanation: isDaemon
                    ? "\(actor) added the launch daemon \(label) at \(path), attributed to \(app). Launch daemons can start as root when your Mac boots."
                    : "\(actor) added the launch agent \(label) at \(path), attributed to \(app). Launch agents can start automatically when you sign in.",
                assessment: "Needs your review",
                recommendedAction: "Review the launch agent and remove it if you did not expect this change.",
                actions: [.showDetails, .dismiss]
            )
        }

        if let removal = signals.first(where: {
            $0.metadata["appleEvent"] == "background-item-removed"
        }) {
            let path = removal.metadata["persistencePath"]
                ?? removal.metadata["itemURL"]
                ?? removal.fileInfo?.path
                ?? "an unknown background item"
            let label = removal.metadata["launchItemLabel"]
                ?? URL(fileURLWithPath: path).deletingPathExtension().lastPathComponent
            return AlertPattern(
                headline: "Removed a background item: \(label)",
                explanation: "macOS recorded removal of the background item \(label) at \(path).",
                assessment: "Informational",
                recommendedAction: "No action is needed if you expected this removal.",
                severity: .safe,
                actions: [.showDetails]
            )
        }

        if let profile = signals.first(where: {
            ($0.metadata["reason"] ?? $0.metadata["rule"]) == "shell_profile_modification"
        }) {
            let path = profile.fileInfo?.path ?? profile.metadata["path"] ?? "a shell profile"
            let filename = URL(fileURLWithPath: path).lastPathComponent
            let actor = userReadableProcessName(profile.metadata["fimWriterName"])
                ?? userReadableProcessName(profile.processInfo?.name)
                ?? "Unknown actor"
            let app = userReadableProcessName(profile.metadata["responsibleAppName"])
                ?? userReadableProcessName(profile.processInfo?.parentName)
            let context = app.map { "\(actor), via \($0)" } ?? actor
            return AlertPattern(
                headline: "Changed your shell profile (\(filename)) — \(context)",
                explanation: "\(context) changed \(path). Shell profiles can run commands whenever a shell starts.",
                assessment: "Needs your review",
                recommendedAction: "Review the change and keep it only if you expected it.",
                actions: [.showDetails, .dismiss]
            )
        }

        if let credential = signals.first(where: {
            $0.metadata["detectionKind"] == "credential-access"
        }) {
            let storeName = credential.metadata["credentialStore"] ?? "credential data"
            let reason = credential.metadata["reason"] ?? credential.metadata["rule"] ?? ""
            let behavior: String = switch reason {
            case "credential_store_access": Self.credentialStoreAccessTitle(storeName)
            case "keychain_store_transfer": "Copied the Keychain"
            case "keychain_secret_read", "keychain_command_correlation", "keychain_dump":
                "Read a Keychain secret"
            case "hidden_password_prompt": "Requested a hidden password"
            default: Self.credentialStoreAccessTitle(storeName)
            }
            let actor = credential.processInfo?.name
                ?? credential.processInfo.map { URL(fileURLWithPath: $0.path).lastPathComponent }
                ?? "unknown process"
            let chain = credential.metadata["responsibleChain"]?
                .components(separatedBy: " → ") ?? []
            let via = chain.dropFirst().dropLast().last
            let context = via.map { "\(actor), via \($0)" } ?? actor
            let chainText = chain.isEmpty ? "an unknown chain" : chain.joined(separator: " → ")
            if credential.metadata["endpointDecision"] == "deny" {
                return AlertPattern(
                    headline: "Blocked access to \(storeName) (\(context))",
                    explanation: "Nick stopped \(actor) from opening the credential store.",
                    assessment: "Blocked",
                    recommendedAction: "Review the process if you did not expect this attempt.",
                    actions: [.showDetails, .dismiss]
                )
            }
            let trigger: String = switch reason {
            case "keychain_store_transfer": "a Keychain transfer outside its protected folder"
            case "keychain_command_correlation": "a recent hidden password prompt in the same responsible chain"
            case "keychain_secret_read": "a command that requested a stored Keychain secret"
            case "credential_store_access": "a credential-store access rule"
            case "hidden_password_prompt": "a hidden password prompt"
            case "keychain_dump": "a command that requested Keychain contents"
            default: "the \(reason.isEmpty ? "credential access" : reason) rule"
            }
            let explanation: String
            if reason == "keychain_store_transfer" {
                let source = credential.metadata["credentialSource"] ?? "an unknown Keychain path"
                let destination = credential.metadata["credentialDestination"] ?? "an unknown destination"
                explanation = "\(actor) copied Keychain data from \(source) → \(destination) in the responsible chain \(chainText), triggering \(trigger)."
            } else {
                let action = Self.credentialActionPhrase(reason: reason, storeName: storeName)
                let starter = userReadableProcessName(credential.processInfo?.parentName)
                let appChain = chain.filter { $0.caseInsensitiveCompare(actor) != .orderedSame }
                let appContext = appChain.isEmpty ? "an unknown app chain" : appChain.joined(separator: " → ")
                if let starter, appContext.localizedCaseInsensitiveContains(starter) == false {
                    explanation = "\(actor) \(action), started by \(starter) in \(appContext). Nick matched \(trigger)."
                } else {
                    explanation = "\(actor) \(action), started in \(appContext). Nick matched \(trigger)."
                }
            }
            return AlertPattern(
                headline: "\(behavior) (\(context))",
                explanation: explanation,
                assessment: "Needs your review",
                recommendedAction: "Check whether you expected this app to access the credential store.",
                severity: credential.metadata["ruleTier"] == "protected" ? .critical : .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        if let chainSignal = signals.first(where: {
            ["browser_to_shell", "office_to_shell", "pdf_to_shell", "app_to_downloader", "deep_shell_nesting"]
                .contains($0.metadata["reason"] ?? "")
        }) {
            let reason = chainSignal.metadata["reason"] ?? ""
            let actor = userReadableProcessName(chainSignal.processInfo?.name) ?? "a process"
            let parent = userReadableProcessName(chainSignal.processInfo?.parentName)
                ?? userReadableProcessName(chainSignal.metadata["responsibleAppName"])
                ?? "An app"
            let action: String = switch reason {
            case "app_to_downloader": "started \(actor) to download a file"
            case "browser_to_shell": "started the shell \(actor) from a browser"
            case "office_to_shell": "started the shell \(actor) from a document app"
            case "pdf_to_shell": "started the shell \(actor) from a PDF app"
            default: "started a deep shell chain ending in \(actor)"
            }
            return AlertPattern(
                headline: "\(parent) \(action)",
                explanation: "Nick observed that \(parent) \(action). Review it if you did not expect this process chain.",
                assessment: "Needs your review",
                recommendedAction: "Check the initiating app and command before allowing it to run again.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Camera / microphone ---
        if hasCapture {
            let mediaType = signals.compactMap { $0.metadata["mediaType"] }.first ?? "camera or microphone"
            let device = signals.compactMap { $0.metadata["deviceName"] }.first ?? mediaType
            let isInactive = signals.allSatisfy {
                $0.metadata["reason"] == "capture_device_inactive"
            }
            let isSimulatorActivity = signals.contains(where: isSimulatorCapture)
            let hasAuthoritativeAttribution = signals.allSatisfy {
                $0.metadata["attributionConfidence"] == "authoritative"
            }
            let hasContextualAttribution = signals.contains {
                $0.metadata["attributionConfidence"] == "contextual"
            }

            if isInactive {
                return AlertPattern(
                    headline: "\(device) became inactive",
                    explanation: "Nick observed that the \(mediaType) stopped streaming.",
                    assessment: "No longer active",
                    recommendedAction: "No action is needed.",
                    severity: .safe,
                    actions: [.showDetails, .dismiss]
                )
            }

            if hasContextualAttribution {
                let foregroundApp = displayProcess ?? "another app"
                return AlertPattern(
                    headline: "\(device) became active while \(foregroundApp) was frontmost",
                    explanation: "Nick observed \(mediaType) activity while \(foregroundApp) was the foreground app. This is useful context, but it is not proof that \(foregroundApp) owned the capture session.",
                    assessment: "Informational activity",
                    recommendedAction: "If this matches what you were doing, no action is needed. If it is unexpected, check the macOS privacy indicator and review \(mediaType) permissions in System Settings → Privacy & Security.",
                    severity: .safe,
                    actions: [.showDetails, .dismiss]
                )
            }

            if !hasAuthoritativeAttribution {
                return AlertPattern(
                    headline: "\(device) became active",
                    explanation: "Nick observed \(mediaType) activity, but macOS did not provide reliable information about which app owned the session. Older Nick versions guessed from recently launched processes; names such as Mail, Node, or Photos in those alerts were not evidence that those apps used your \(mediaType).",
                    assessment: "Informational activity",
                    recommendedAction: "If this matches an app you were using, such as Driftor checking whether you are present, no action is needed. If it is unexpected, check the macOS privacy indicator and review \(mediaType) permissions in System Settings → Privacy & Security.",
                    severity: .safe,
                    actions: [.showDetails, .dismiss]
                )
            }

            if isSimulatorActivity {
                return AlertPattern(
                    headline: "\(device) was used by iOS Simulator",
                    explanation: "\(displayProcess ?? "An Apple simulator service") accessed the \(mediaType) while running inside Xcode's iOS Simulator. "
                        + "Simulator components use ad-hoc signatures, so that signature alone is not evidence of malware.",
                    assessment: "Likely safe developer activity",
                    recommendedAction: "Keep it if you were using Xcode or Simulator. Otherwise, quit Simulator and check whether the camera indicator turns off.",
                    severity: .safe,
                    actions: [.showDetails, .dismiss]
                )
            }

            let isUntrusted = firstProcess.map {
                $0.signingStatus == .unsigned || $0.signingStatus == .invalid
            } ?? false
            return AlertPattern(
                headline: "\(displayProcess ?? "An unidentified app") used your \(mediaType)",
                explanation: "\(device) became active and Nick attributed the activity to \(displayProcess ?? "an unidentified app"). "
                    + (isUntrusted
                        ? "The app does not have a valid code signature, which makes this activity more concerning."
                        : "Camera or microphone use can be normal; this event alone does not prove the app is dangerous."),
                assessment: isUntrusted ? "Potentially dangerous" : "Needs your review",
                recommendedAction: "If you expected this, keep the app. If not, quit it and remove its \(mediaType) permission in System Settings → Privacy & Security.",
                severity: isUntrusted ? .critical : .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Protected dual-use command behavior ---
        // Exec-time evidence from the system extension is stronger than the
        // periodic process inventory's generic developer-tool heuristic. Keep
        // the wording factual: Nick observed the launch; it did not prove that
        // a payload ran successfully and it did not block the command.
        if hasProtectedCommandEvidence {
            let reason = signals.compactMap { $0.metadata["reason"] }
                .first(where: protectedCommandReasons.contains) ?? ""
            let isDownloadPipe = reason == "curl_pipe_shell"
                || reason == "wget_pipe_shell"
                || reason == "download_pipe_interpreter"
            let commandPresentation = Self.protectedCommandPresentation(reason: reason)
            return AlertPattern(
                headline: isDownloadPipe
                    ? "Download-to-shell command detected"
                    : commandPresentation.title,
                explanation: isDownloadPipe
                    ? "Nick saw a shell run a command that sends downloaded content directly to a shell interpreter. Nick recorded the launch; it did not block it."
                    : commandPresentation.explanation,
                assessment: "Potentially dangerous",
                recommendedAction: "Review the initiating app and command context. If you did not run it, stop the related process and investigate how it started.",
                severity: signals.contains(where: { $0.severity == .critical }) ? .critical : .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Ransomware ---
        if title.contains("ransomware") || title.contains("mass rename") || title.contains("canary") {
            return AlertPattern(
                headline: "Possible ransomware detected",
                explanation: "An app rapidly changed several files, which can happen during encryption or mass renaming. "
                    + "That pattern is associated with ransomware, but Nick needs the app and file context before calling it a confirmed infection.",
                assessment: "Potentially dangerous",
                recommendedAction: "Pause work in the named app and review the affected files. If you do not recognize the app, quit it before continuing.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Developer shell / build workflow ---
        // Shell and transfer utilities are dual-use. Attribute the concrete parent
        // and executable instead of treating names such as curl, zsh, or swift-build
        // as malware identities.
        if isDeveloperWorkflow && !hasYARA && !hasPersistence {
            let origin = parentName.map { "\($0) started \(displayProcess ?? "a command-line tool")" }
                ?? "Nick could not identify the app that started \(displayProcess ?? "this command-line tool")"
            return AlertPattern(
                headline: "Developer command needs context",
                explanation: "\(origin). This is common during builds, SSH sessions, package downloads, and local development. The same tools can also be misused by scripts, so Nick is showing the exact origin instead of calling the tool itself malware.",
                assessment: "Likely developer activity",
                recommendedAction: "Keep it if you started this build, terminal, SSH, or editor task. If not, review the origin and command details before allowing this behavior.",
                severity: .warning,
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Reverse shell ---
        if features.contains("shell") && hasNetwork {
            return AlertPattern(
                headline: "Possible remote access detected",
                explanation: "A command-line tool on your Mac was connecting to an outside server. "
                    + "This pattern can be a remote shell, but it is also normal when you intentionally use SSH or developer tools. "
                    + "Nick detected the connection; this alert does not mean the connection was blocked.",
                assessment: "Potentially dangerous",
                recommendedAction: "If you started an SSH or remote-development session, keep it. Otherwise, quit the named process and review how it started.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Unsigned binary in temp ---
        if features.contains("unsigned") && features.contains("tmp") {
            return AlertPattern(
                headline: "An untrusted app ran from a temporary folder",
                explanation: "An unverified app ran from a temporary folder. "
                    + "Installers sometimes do this, but malware also uses temporary folders to hide downloaded programs. "
                    + "Nick flagged the app; check its name and origin before assuming it is harmful.",
                assessment: "Potentially dangerous",
                recommendedAction: "Keep it only if it belongs to an installer or app you just opened. Otherwise, quit it and show the file in Finder before deleting anything.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Persistence change ---
        if hasPersistence {
            return AlertPattern(
                headline: "New startup item detected",
                explanation: "Something was added to run automatically when your Mac starts up. "
                    + "While some apps do this normally, malware also uses this trick to stay on your Mac. "
                    + "Review this item and remove it if you don't recognize it.",
                assessment: "Needs your review",
                recommendedAction: "Keep it if you recognize the app. Otherwise, show its location before removing it.",
                actions: [.keepBlocked, .allowOnce, .showDetails]
            )
        }

        // --- YARA match ---
        if hasYARA {
            // A YARA rule is pattern evidence, not identity evidence. Severity
            // expresses the rule author's concern; it does not turn a heuristic
            // into a confirmed malicious hash.
            let signedSoftware = signals.contains(where: isSignedInstalledSoftware)
            return AlertPattern(
                headline: signedSoftware
                    ? "Signed software matched a detection rule"
                    : "A file matched a suspicious behavior pattern",
                explanation: signedSoftware
                    ? "\(displayProcess ?? "A signed app") matched a broad malware-detection pattern. Its valid signature and installed location are important evidence that this may be legitimate updater or application code; a rule match alone is not proof of malware."
                    : "A file contains instructions sometimes used to change startup settings or perform other sensitive actions. Legitimate installers, developer builds, and security tools can contain the same instructions, so this is not a confirmed malware detection.",
                assessment: "Needs your review",
                recommendedAction: "Check the file name, location, and detection rule. Accept it if you recognize the app or build; quarantine it only after reviewing the file.",
                severity: .warning,
                actions: [.keepBlocked, .allowOnce, .quarantine, .showDetails, .dismiss]
            )
        }

        // --- Network extension findings ---
        if hasNetwork && !features.contains("shell") {
            if let known = signals.first(where: {
                $0.metadata["reason"] == "network_extension_knownThreat"
            }) {
                let app = NetworkEventContext.displayName(for: known.metadata["appIdentifier"])
                let domain = known.metadata["destination"] ?? "the destination"
                return AlertPattern(
                    headline: "Known dangerous destination",
                    explanation: "\(app) tried to connect to \(domain), a known dangerous destination. Nick recorded the attempt; it did not block it.",
                    assessment: "Known threat",
                    recommendedAction: "Review the attempted destination and quit the app if you did not expect it.",
                    severity: .critical,
                    actions: [.showDetails, .dismiss]
                )
            }
            if let heuristic = signals.first(where: {
                $0.metadata["reason"] == "network_extension_scamGuardian"
            }) {
                let app = NetworkEventContext.displayName(for: heuristic.metadata["appIdentifier"])
                let domain = heuristic.metadata["destination"] ?? "the destination"
                return AlertPattern(
                    headline: "Possible phishing destination",
                    explanation: "\(app) tried to connect to \(domain), which matched a phishing heuristic. Nick recorded the attempt; it did not block it.",
                    assessment: "Needs your review",
                    recommendedAction: "Review the attempted destination and quit the app if you did not expect it.",
                    actions: [.showDetails, .dismiss]
                )
            }
            let networkSignal = signals.first(where: { signal in
                signal.metadata["reason"]?.hasPrefix("network_extension_") == true
            }) ?? signals.first(where: { $0.source == .network })
            let recordedName = networkSignal?.processInfo?.name
                ?? networkSignal?.networkInfo?.processName
                ?? networkSignal?.metadata["process"]
            let app = userReadableProcessName(recordedName)
                ?? NetworkEventContext.displayName(for: networkSignal?.metadata["appIdentifier"])
            let destination = networkSignal?.metadata["destination"]
                ?? networkSignal?.networkInfo?.remoteAddress ?? "a remote endpoint"

            // Render legacy socket-only records accurately without changing their
            // evidence or review state. Independent findings keep their own policy.
            if (alert.severity == .info || alert.severity == .low),
               !signals.isEmpty && signals.allSatisfy({
                   $0.source == .network && $0.metadata["reason"] == "raw_ip_outbound"
                       && ($0.severity == .info || $0.severity == .low)
               }) {
                return AlertPattern(
                    headline: "\(app) connected to \(destination)",
                    explanation: "Nick observed a network connection from \(app) to \(destination). "
                        + "The numeric socket address does not show whether the app used DNS. "
                        + "This connection alone is not evidence of a threat.",
                    assessment: "Network activity observed",
                    recommendedAction: "No action is needed for this observation alone. Review any separate warning about the process or destination.",
                    severity: .safe,
                    actions: [.showDetails, .dismiss]
                )
            }
            return AlertPattern(
                headline: "\(app) made an unusual connection to \(destination)",
                explanation: "\(app) tried to connect to \(destination), which Nick flagged as potentially unusual. "
                    + "This can be malware communication, but raw IP addresses and uncommon ports are also used by legitimate software. "
                    + "Nick recorded the attempt; passive monitoring did not block it.",
                assessment: "Needs your review",
                recommendedAction: "Keep the app if you recognize it and expected network activity. Otherwise, quit it and review the destination in Details.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- File integrity violation ---
        if hasFilesystem {
            let pendingFIM = signals.contains { $0.metadata["fimStatus"] == "pending" }
            if let launchFile = signals.first(where: {
                let path = $0.fileInfo?.path ?? $0.metadata["path"] ?? ""
                return path.lowercased().contains("/launchagents/")
                    || path.lowercased().contains("/launchdaemons/")
            }) {
                let path = launchFile.fileInfo?.path ?? launchFile.metadata["path"] ?? "an unknown path"
                let isDaemon = path.lowercased().contains("/launchdaemons/")
                let actor = userReadableProcessName(
                    launchFile.processInfo?.name ?? launchFile.metadata["fimWriterName"]
                ) ?? "Unknown actor"
                let app = launchFile.metadata["responsibleAppName"] ?? "Unknown app"
                return AlertPattern(
                    headline: "Changed a \(isDaemon ? "launch daemon" : "launch agent") file: \(path) (\(actor), via \(app))",
                    explanation: "\(actor) changed \(path), attributed to \(app). This file can configure software to start automatically \(isDaemon ? "as root when your Mac boots" : "when you sign in").",
                    assessment: "Needs your review",
                    recommendedAction: "Keep the change only if you expected this startup item.",
                    severity: isDaemon ? .critical : .warning,
                    actions: [.showDetails, .dismiss]
                )
            }
            let fileSignal = signals.first(where: { $0.fileInfo?.path != nil })
            let path = fileSignal?.fileInfo?.path ?? "an unknown protected path"
            let actor = userReadableProcessName(fileSignal?.processInfo?.name) ?? "Unknown actor"
            let app = fileSignal?.metadata["responsibleAppName"] ?? "Unknown app"
            return AlertPattern(
                headline: pendingFIM
                    ? "Changed a protected file: \(path) (\(actor), via \(app))"
                    : "Changed a system file: \(path) (\(actor), via \(app))",
                explanation: "\(actor) changed \(path), attributed to \(app). This file can affect how your Mac operates.",
                assessment: "Needs your review",
                recommendedAction: "Keep the change if it followed an app or macOS update. Otherwise, show the file and review its source.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Fork bomb / resource abuse ---
        if title.contains("fork") || title.contains("excessive") || title.contains("resource") {
            return AlertPattern(
                headline: "An app may be overwhelming your Mac",
                explanation: "An app was using your Mac's resources in a way that could slow it down or crash it. "
                    + "Nick detected the pattern, but this alert alone does not confirm that the app was stopped or that it is malware.",
                assessment: "Potentially disruptive",
                recommendedAction: "Quit the app if your Mac is slow or unresponsive. Keep it running only if you recognize it and expected the workload.",
                actions: [.showDetails, .dismiss]
            )
        }

        // --- Generic fallback ---
        return AlertPattern(
            headline: genericHeadline(alert: alert, processName: displayProcess),
            explanation: genericExplanation(alert: alert, processName: displayProcess),
            assessment: "Needs your review",
            recommendedAction: cleanRecommendation(alert.recommendedAction),
            actions: [.showDetails, .dismiss]
        )
    }

    private static func credentialActionPhrase(reason: String, storeName: String) -> String {
        switch reason {
        case "keychain_secret_read", "keychain_command_correlation", "keychain_dump":
            return "read a Keychain secret"
        case "hidden_password_prompt":
            return "requested a hidden password"
        case "credential_store_access":
            let title = credentialStoreAccessTitle(storeName)
            return title.prefix(1).lowercased() + title.dropFirst()
        default:
            return "accessed credential data"
        }
    }

    private static func protectedCommandPresentation(reason: String) -> (title: String, explanation: String) {
        switch reason {
        case "download_chmod_execute":
            return ("Command to download and run a file", "Nick saw a command to download a file, make it executable and run it. Nick recorded the command launch and cannot confirm whether the file ran.")
        case "quarantine_removal":
            return ("Removed macOS quarantine metadata", "A command attempted to remove macOS download quarantine metadata. Nick recorded the command and its initiating app.")
        case "launchctl_tmp":
            return ("Loaded a temporary background service", "launchctl was used with an item from a temporary location, which can create persistence. Nick recorded the command and its initiating app.")
        case "cron_modification", "crontab_modify":
            return ("Changed scheduled cron jobs", "A command changed scheduled jobs that can run automatically. Nick recorded the command and its initiating app.")
        case "mktemp_execute":
            return ("Executed a newly created temporary file", "A command created and executed content from a temporary location. Nick recorded the command and its initiating app.")
        case "decoded_payload_interpreter", "base64_payload":
            return ("Decoded content was sent to an interpreter", "A command decoded content and sent it to an interpreter as code. Nick recorded the command and its initiating app.")
        case "encoded_payload":
            return ("Decoded encoded content", "A command decoded encoded content. Nick recorded it for context; no interpreter execution was observed.")
        case "osascript_shell":
            return ("AppleScript launched a shell command", "osascript launched a shell command. Nick recorded the command and its initiating app.")
        default:
            return ("Security-sensitive command detected", "A command was launched with arguments associated with a security-sensitive change. Nick recorded the command and its initiating app.")
        }
    }

    static func userFacingTamperOperation(_ operation: String?) -> String {
        switch operation {
        case "unlink": "delete"
        case "rename-source", "rename-destination": "move or rename"
        case "open-for-write", "truncate": "modify"
        case "create": "create"
        case "link": "link"
        case "clone": "clone"
        case "copyfile": "copy"
        case .some(let value) where !value.isEmpty: value
        default: "change"
        }
    }

    private static func credentialStoreAccessTitle(_ storeName: String) -> String {
        switch storeName {
        case CredentialAccessPolicy.Store.browserCookies.rawValue: "Opened browser cookies"
        case CredentialAccessPolicy.Store.browserLogins.rawValue: "Opened saved browser logins"
        case CredentialAccessPolicy.Store.keychain.rawValue: "Opened the Keychain"
        case CredentialAccessPolicy.Store.sshPrivateKey.rawValue: "Opened an SSH private key"
        case CredentialAccessPolicy.Store.cryptocurrencyWallet.rawValue: "Opened cryptocurrency wallet data"
        case CredentialAccessPolicy.Store.browserWallet.rawValue: "Opened browser wallet data"
        case CredentialAccessPolicy.Store.cloudCredential.rawValue: "Opened cloud credentials"
        case CredentialAccessPolicy.Store.messagingSession.rawValue: "Opened a messaging session"
        case CredentialAccessPolicy.Store.notesData.rawValue: "Opened Notes data"
        case CredentialAccessPolicy.Store.walletPass.rawValue: "Opened Wallet passes"
        case CredentialAccessPolicy.Store.passwordPrompt.rawValue: "Requested a hidden password"
        default: "Opened \(storeName)"
        }
    }

    private static func friendlyTCCService(_ rawService: String?) -> String {
        guard let rawService, !rawService.isEmpty else { return "privacy" }
        let service = rawService.lowercased()
        if service.contains("camera") { return "Camera" }
        if service.contains("microphone") { return "Microphone" }
        if service.contains("screencapture") || service.contains("screenrecording") {
            return "Screen Recording"
        }
        if service.contains("accessibility") { return "Accessibility" }
        if service.contains("systempolicyallfiles") { return "Full Disk Access" }
        if service.contains("appleevents") { return "Automation" }
        return rawService.replacingOccurrences(of: "kTCCService", with: "")
    }

    private func isSimulatorCapture(_ signal: ThreatSignal) -> Bool {
        guard signal.source == .avCapture, let path = signal.processInfo?.path else { return false }
        return path.contains("/CoreSimulator/") || path.contains(".simruntime/")
    }

    private func isDeveloperWorkflowSignal(_ signal: ThreatSignal) -> Bool {
        guard let process = signal.processInfo else { return false }
        let processName = process.name.lowercased()
        let parentName = process.parentName?.lowercased() ?? ""
        let developerTools = [
            "xcode", "swift", "swift-build", "sourcekit", "terminal", "iterm",
            "warp", "code", "visual studio code", "git", "ssh", "sshd"
        ]
        let commandLineTools: Set<String> = [
            "bash", "zsh", "sh", "fish", "curl", "git", "ssh", "scp", "rsync",
            "swift", "swift-build", "xcodebuild", "make", "cmake", "python", "node"
        ]
        let hasDeveloperParent = developerTools.contains { parentName.contains($0) }
        let isKnownTool = commandLineTools.contains(processName)
        let isSystemTool = process.path.hasPrefix("/usr/bin/") || process.path.hasPrefix("/bin/")
        let isValidlySigned: Bool
        if case .signed = process.signingStatus { isValidlySigned = true } else { isValidlySigned = false }
        return hasDeveloperParent || (isKnownTool && isSystemTool && isValidlySigned)
    }

    private func isSignedInstalledSoftware(_ signal: ThreatSignal) -> Bool {
        let path = signal.fileInfo?.path ?? signal.processInfo?.path ?? ""
        let installedPath = path.hasPrefix("/Applications/")
            || path.hasPrefix("/Library/")
            || path.hasPrefix("/System/")
        let signingStatus = signal.fileInfo?.signingStatus ?? signal.processInfo?.signingStatus
        guard installedPath, let signingStatus else { return false }
        if case .signed(let teamID, _) = signingStatus { return !teamID.isEmpty }
        return false
    }

    private func isNickDevelopmentArtifact(_ signal: ThreatSignal) -> Bool {
        let paths = [
            signal.fileInfo?.path,
            signal.metadata["path"],
            signal.metadata["script_path"],
            signal.processInfo?.path,
        ].compactMap { $0?.lowercased() }

        return paths.contains { path in
            let isNickProduct = path.contains("/nick.app/contents/")
                || path.hasSuffix("/nick.debug.dylib")
                || path.hasSuffix("/macos/nick")
            let isKnownBuildRoot = path.contains("/nickperformanceaudit")
                || path.contains("/deriveddata/")
                || path.contains("/build/products/")
            return isNickProduct && isKnownBuildRoot
        }
    }

    private func userReadableProcessName(_ name: String?) -> String? {
        guard let name, !name.isEmpty, name != "unknown" else { return nil }
        if name == "shazamd" { return "Shazam service" }
        return name
    }

    private func genericHeadline(alert: ThreatAlert, processName: String?) -> String {
        if !alert.title.isEmpty,
           !alert.title.lowercased().contains("needs your review"),
           !alert.title.lowercased().contains("activity observed") {
            return alert.title
        }
        let reason = alert.contributingSignals.compactMap {
            $0.metadata["reason"] ?? $0.metadata["rule"] ?? $0.metadata["appleEvent"]
        }.first ?? "security-check"
        let readable = reason.replacingOccurrences(of: "_", with: " ")
            .replacingOccurrences(of: "-", with: " ")
        return "Detected: \(readable.prefix(1).uppercased() + String(readable.dropFirst()))"
    }

    private func genericExplanation(alert: ThreatAlert, processName: String?) -> String {
        let process = alert.contributingSignals.compactMap(\.processInfo).first
        let subject: String
        if let processName, let parent = process?.parentName, !parent.isEmpty {
            subject = "\(parent) started \(processName), which triggered a security check."
        } else {
            subject = processName.map { "\($0) triggered a security check." }
            ?? "Nick observed an event that matched a security check."
        }
        let detail = alert.description.trimmingCharacters(in: .whitespacesAndNewlines)
        return "\(subject) This does not by itself prove that your Mac is infected. "
            + (detail.isEmpty ? "Use the technical details if you need more context." : detail)
    }

    private func cleanRecommendation(_ recommendation: String) -> String {
        let trimmed = recommendation.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty || trimmed.lowercased() == "investigate." {
            return "Open the details and check whether you recognize the app or file before deleting anything."
        }
        return trimmed
    }

    // MARK: - Severity Mapping

    private func mapSeverity(_ signal: SignalSeverity) -> UserFacingAlert.AlertSeverity {
        switch signal {
        case .info, .low:
            return .safe
        case .medium:
            return .warning
        case .high, .critical:
            return .critical
        }
    }
}
