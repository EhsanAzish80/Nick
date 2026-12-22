// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Security
import Foundation
import CryptoKit

enum LOLBinExecutionPolicy {
    enum Tier: String, Equatable, Sendable { case observed, review, protected }
    struct Finding: Equatable, Sendable {
        let title: String
        let reason: String
        let severity: String
        let matchedCommand: String?
        let tier: Tier

        init(
            title: String,
            reason: String,
            severity: String,
            matchedCommand: String?,
            tier: Tier = .protected
        ) {
            self.title = title
            self.reason = reason
            self.severity = severity
            self.matchedCommand = matchedCommand
            self.tier = tier
        }
    }

    static func finding(executablePath: String, arguments: [String]) -> Finding? {
        let name = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        let lowered = arguments.joined(separator: " ").lowercased()

        if ["sh", "bash", "zsh", "ksh", "csh", "fish", "dash"].contains(name),
           let command = shellCommand(in: arguments),
           let matched = downloadToShellEvidence(in: command) {
            return Finding(
                title: "Download-to-shell command detected",
                reason: matched.lowercased().range(of: #"\bwget\b"#, options: .regularExpression) != nil
                    ? "wget_pipe_shell"
                    : "curl_pipe_shell",
                severity: "critical",
                matchedCommand: redact(matched)
            )
        }
        if ["sh", "bash", "zsh", "ksh", "dash"].contains(name),
           hasDownloadExecutionChain(arguments) {
            return Finding(
                title: "Command to download and run a file",
                reason: "download_chmod_execute",
                severity: "high",
                matchedCommand: nil
            )
        }
        if name == "osascript", lowered.contains("shell script") {
            return Finding(title: "osascript executing shell command", reason: "osascript_shell", severity: "high", matchedCommand: nil)
        }
        if name == "xattr", lowered.contains("com.apple.quarantine"),
           arguments.contains("-d") || arguments.contains("-c") {
            return Finding(title: "Quarantine attribute removal", reason: "quarantine_removal",
                           severity: "high", matchedCommand: redact(arguments.joined(separator: " ")))
        }
        if ["python", "python3", "ruby", "perl"].contains(name),
           ["base64", "b64decode", "decode64"].contains(where: lowered.contains),
           ["exec(", "eval(", "system(", "popen(", "`"].contains(where: lowered.contains) {
            return Finding(title: "Encoded payload execution", reason: "base64_payload", severity: "high", matchedCommand: nil)
        }
        if isStandaloneDecoder(name: name, arguments: arguments) {
            return Finding(
                title: "Decoded an encoded payload",
                reason: "encoded_payload",
                severity: "medium",
                matchedCommand: redact(arguments.joined(separator: " ")),
                tier: .observed
            )
        }
        if name == "env", isEnvironmentClearedShellProxy(arguments) {
            return Finding(
                title: "System utility started a shell with a cleared environment",
                reason: "system_binary_proxy",
                severity: "medium",
                matchedCommand: redact(arguments.joined(separator: " ")),
                tier: .review
            )
        }
        if name == "chmod", isRiskyPermissionChange(arguments) {
            return Finding(
                title: "Made a file executable with unsafe permissions",
                reason: "permission_modification",
                severity: "high",
                matchedCommand: redact(arguments.joined(separator: " ")),
                tier: .review
            )
        }
        if name == "system_profiler", isBroadSystemInventory(arguments) {
            return Finding(
                title: "Collected detailed Mac system information",
                reason: "system_discovery",
                severity: "low",
                matchedCommand: redact(arguments.joined(separator: " ")),
                tier: .review
            )
        }
        if name == "ps", isBroadProcessInventory(arguments) {
            return Finding(
                title: "Listed running processes with parent and command details",
                reason: "process_discovery",
                severity: "low",
                matchedCommand: redact(arguments.joined(separator: " ")),
                tier: .review
            )
        }
        if name == "launchctl",
           ["load", "bootstrap", "submit"].contains(where: arguments.map { $0.lowercased() }.contains),
           lowered.range(of: #"/(private/)?(tmp|var/folders)/"#, options: .regularExpression) != nil {
            return Finding(title: "Temporary-directory launch agent load", reason: "launchctl_tmp", severity: "critical", matchedCommand: nil)
        }
        if name == "crontab" {
            let operands = Array(arguments.drop(while: { URL(fileURLWithPath: $0).lastPathComponent.lowercased() == "crontab" }))
            if operands.contains("-e") || operands.contains("-r") || operands == ["-"]
                || operands.contains(where: { !$0.hasPrefix("-") }) {
                return Finding(title: "Added a cron job", reason: "cron_modification", severity: "medium", matchedCommand: nil)
            }
        }
        if ["sh", "bash", "zsh"].contains(name), hasTemporaryPayloadExecution(arguments: arguments) {
            return Finding(title: "Shell creating and executing a temporary file", reason: "mktemp_execute", severity: "medium", matchedCommand: nil)
        }
        return nil
    }

    /// Recognizes explicit invocation of a mktemp result, not merely creation,
    /// redirection, diffing or the presence of shell control operators. This is
    /// intentionally a bounded syntax recognizer, not a shell interpreter.
    static func hasTemporaryPayloadExecution(arguments: [String]) -> Bool {
        guard let command = shellCommand(in: arguments) else { return false }
        var temporaryVariables = Set<String>()
        for words in shellStatements(command) {
            var tokens = words
            while let first = tokens.first, ["local", "export", "readonly"].contains(first) {
                tokens.removeFirst()
            }
            while let first = tokens.first, let equal = first.firstIndex(of: "=") {
                let key = String(first[..<equal])
                guard key.range(of: #"^[A-Za-z_][A-Za-z0-9_]*$"#, options: .regularExpression) != nil else { break }
                let value = String(first[first.index(after: equal)...])
                if isMktempSubstitution(value) { temporaryVariables.insert(key) }
                else { temporaryVariables.remove(key) }
                tokens.removeFirst()
            }
            func isTemporaryReference(_ token: String) -> Bool {
                let value = unquoteShellWord(token)
                return temporaryVariables.contains { value == "$" + $0 || value == "${" + $0 + "}" }
                    || isMktempSubstitution(value)
            }
            guard !tokens.isEmpty else { continue }
            if tokens.first == "exec" { tokens.removeFirst() }
            guard let executable = tokens.first else { continue }
            if isTemporaryReference(executable) { return true }
            let name = (unquoteShellWord(executable) as NSString).lastPathComponent
            let interpreters = ["sh", "bash", "zsh", "dash", "ksh", "python", "python3", "ruby", "perl", ".", "source"]
            guard interpreters.contains(name) else { continue }
            let operands = tokens.dropFirst()
            // -c/-e execute a command string, not the supplied temporary file.
            guard !operands.contains(where: { $0 == "-c" || $0 == "-e" }) else { continue }
            if let file = operands.first(where: { !$0.hasPrefix("-") }), isTemporaryReference(file) { return true }
        }
        return false
    }

    private static func unquoteShellWord(_ word: String) -> String {
        guard word.count >= 2, word.first == "\"", word.last == "\"" else { return word }
        return String(word.dropFirst().dropLast())
    }

    private static func isMktempSubstitution(_ word: String) -> Bool {
        let value = unquoteShellWord(word)
        return value.range(of: #"^\$\(\s*(?:/usr/bin/)?mktemp(?:\s[^\n]*)?\)$"#, options: .regularExpression) != nil
            || value.range(of: #"^`\s*(?:/usr/bin/)?mktemp(?:\s[^\n]*)?`$"#, options: .regularExpression) != nil
    }

    private static func shellStatements(_ command: String) -> [[String]] {
        var statements: [[String]] = [], words: [String] = []
        var word = "", quote: Character?, escaped = false, substitutionDepth = 0
        var comment = false
        let chars = Array(command)
        func finishWord() { if !word.isEmpty { words.append(word); word = "" } }
        func finishStatement() { finishWord(); if !words.isEmpty { statements.append(words); words = [] } }
        for (index, char) in chars.enumerated() {
            if comment {
                if char == "\n" { comment = false; finishStatement() }
                continue
            }
            if escaped { word.append(char); escaped = false; continue }
            if char == "\\", quote != "'" { word.append(char); escaped = true; continue }
            if let current = quote {
                word.append(char)
                if char == current { quote = nil }
                continue
            }
            if char == "'" || char == "\"" || char == "`" { quote = char; word.append(char); continue }
            if char == "(", index > 0, chars[index - 1] == "$" { substitutionDepth += 1; word.append(char); continue }
            if substitutionDepth > 0 {
                if char == "(" { substitutionDepth += 1 }
                if char == ")" { substitutionDepth -= 1 }
                word.append(char); continue
            }
            if char == "#", word.isEmpty { comment = true; continue }
            if char == ";" || char == "&" || char == "|" || char == "\n" { finishStatement() }
            else if char.isWhitespace { finishWord() }
            else { word.append(char) }
        }
        finishStatement()
        return statements
    }

    private static func isStandaloneDecoder(name: String, arguments: [String]) -> Bool {
        let args = arguments.dropFirst().map { $0.lowercased() }
        switch name {
        case "base64": return args.contains("-d") || args.contains("--decode")
        case "openssl":
            return (args.contains("base64") || args.contains("enc"))
                && (args.contains("-d") || args.contains("-decode"))
        case "xxd": return args.contains("-r") || args.contains("-revert")
        default: return false
        }
    }

    private static func isEnvironmentClearedShellProxy(_ arguments: [String]) -> Bool {
        let args = Array(arguments.dropFirst())
        guard args.contains("-i") || args.contains("--ignore-environment") else { return false }
        guard let shellIndex = args.firstIndex(where: { argument in
            ["sh", "bash", "zsh", "ksh", "dash"].contains(
                URL(fileURLWithPath: argument).lastPathComponent.lowercased()
            )
        }) else { return false }
        return args.dropFirst(shellIndex + 1).contains { argument in
            argument == "--command" || (argument.hasPrefix("-") && argument.dropFirst().contains("c"))
        }
    }

    private static func isRiskyPermissionChange(_ arguments: [String]) -> Bool {
        for argument in arguments.dropFirst() where !argument.hasPrefix("-") {
            let mode = argument.lowercased()
            if mode.range(of: #"^(?:0?[467][0-7]{3})$"#, options: .regularExpression) != nil {
                return true
            }
            if mode.contains("+s") || mode.contains("a+w") || mode.contains("o+w") {
                return true
            }
        }
        return false
    }

    private static func isBroadSystemInventory(_ arguments: [String]) -> Bool {
        let lowered = arguments.dropFirst().map { $0.lowercased() }
        return lowered.contains("spsoftwaredatatype")
            || lowered.contains("sphardwaredatatype")
            || lowered.contains("-detaillevel")
    }

    private static func isBroadProcessInventory(_ arguments: [String]) -> Bool {
        let lowered = arguments.dropFirst().map { $0.lowercased() }
        let joined = lowered.joined(separator: " ")
        let selectsAll = lowered.contains("-e")
            || lowered.contains("-a")
            || lowered.contains("-ax")
            || lowered.contains("-axo")
            || joined.contains("-a") && joined.contains("x")
        let requestsLineage = joined.contains("ppid")
        let requestsCommand = joined.contains("command") || joined.contains("comm")
        return selectsAll && requestsLineage && requestsCommand
    }

    /// A temporary-file execution is routine only when both the actor and its
    /// responsible app chain were validated, and there is no download or
    /// quarantine provenance. Names and paths never qualify the downgrade.
    static func mktempTier(
        actorIdentityValidated: Bool,
        responsibleChainValidated: Bool,
        hasNetworkOrigin: Bool,
        hasQuarantineOrigin: Bool
    ) -> Tier {
        actorIdentityValidated && responsibleChainValidated
            && !hasNetworkOrigin && !hasQuarantineOrigin ? .observed : .protected
    }

    /// Discovery commands are useful evidence when they are part of a hostile
    /// chain, but ordinary validated developer tooling inventories processes
    /// and the Mac constantly. Keep the standalone event in the timeline and
    /// escalate only when provenance supplies another suspicious signal.
    static func effectiveTier(
        for finding: Finding,
        actorIdentityValidated: Bool,
        responsibleChainValidated: Bool,
        hasNetworkOrigin: Bool,
        hasQuarantineOrigin: Bool,
        isAppleCrashDiagnostics: Bool = false,
        isScopedUpdaterMaintenance: Bool = false
    ) -> Tier {
        guard actorIdentityValidated,
              responsibleChainValidated || (finding.reason == "system_discovery" && isAppleCrashDiagnostics),
              !hasNetworkOrigin, !hasQuarantineOrigin else { return finding.tier }
        switch finding.reason {
        case "quarantine_removal" where isScopedUpdaterMaintenance:
            return .observed
        case "mktemp_execute", "system_discovery", "process_discovery":
            return .observed
        default:
            return finding.tier
        }
    }

    static func isScopedGoogleUpdaterQuarantineRemoval(
        arguments: [String], updaterExecutable: String
    ) -> Bool {
        guard arguments.count == 4, arguments[1] == "-d",
              arguments[2] == "com.apple.quarantine", arguments[3].hasPrefix("/") else { return false }
        let executable = URL(fileURLWithPath: updaterExecutable).resolvingSymlinksInPath().path
        let destination = URL(fileURLWithPath: arguments[3]).resolvingSymlinksInPath().path
        guard let bundleBoundary = executable.range(of: "/GoogleUpdater.app/Contents/") else { return false }
        let contents = executable[..<bundleBoundary.upperBound]
        return destination.hasPrefix(contents) && FileManager.default.fileExists(atPath: destination)
    }

    static func isScopedChromeQuarantineRemoval(
        arguments: [String], validatedTargetTeam: String?
    ) -> Bool {
        guard validatedTargetTeam == "EQHXZ8M8AV", arguments.count == 5,
              arguments[1] == "-d", arguments[2] == "-r",
              arguments[3] == "com.apple.quarantine",
              arguments[4] == "/Applications/Google Chrome.app" else { return false }
        return URL(fileURLWithPath: arguments[4]).resolvingSymlinksInPath().path == arguments[4]
    }

    /// Extracts the command supplied to a shell's command flag. A shell with no
    /// captured command is not evidence of download-to-shell execution.
    // Only the single -c program is executable text. Later arguments are data.
    // Match literal intent at exec time without a process poll or filesystem lookup.
    private static func hasDownloadExecutionChain(_ arguments: [String]) -> Bool {
        guard arguments.count >= 3, ["-c", "-lc", "-cl"].contains(arguments[1]) else { return false }
        let program = arguments[2]
        guard program.utf8.count <= 8192, program.contains("chmod"),
              program.contains("curl") || program.contains("wget"),
              !program.contains("|"), !program.replacingOccurrences(of: "&&", with: "").contains("&")
        else { return false }
        let commands = shellStatements(program)
        guard commands.count == 3, commands[1].count == 3,
              ["chmod", "/bin/chmod"].contains(commands[1][0]),
              ["+x", "u+x", "a+x", "700", "755", "0700", "0755"].contains(commands[1][1]),
              let output = explicitDownloadOutput(commands[0]),
              output.range(of: #"^(?:/|\./)[a-zA-Z0-9._/-]+$"#, options: .regularExpression) != nil,
              output == unquoteShellWord(commands[1][2])
        else { return false }
        let launch = commands[2].dropFirst(commands[2].first == "exec" ? 1 : 0)
        return launch.first.map(unquoteShellWord) == output
    }

    private static func explicitDownloadOutput(_ words: [String]) -> String? {
        guard let tool = words.first else { return nil }
        let curl = ["curl", "/usr/bin/curl"].contains(tool)
        guard curl || ["wget", "/usr/local/bin/wget", "/opt/homebrew/bin/wget"].contains(tool)
        else { return nil }
        var args = words.dropFirst()
        var output: String?
        var hasURL = false
        while let arg = args.popFirst() {
            let value = unquoteShellWord(arg)
            if value.hasPrefix("https://") || value.hasPrefix("http://") {
                guard !hasURL else { return nil }
                hasURL = true
            } else if arg == (curl ? "--output" : "--output-document")
                        || arg.range(of: curl ? #"^-[fsSLk]*o$"# : #"^-[q]*O$"#, options: .regularExpression) != nil {
                guard output == nil, let path = args.popFirst() else { return nil }
                output = unquoteShellWord(path)
            } else if arg.range(of: curl ? #"^-[fsSLk]+$"# : #"^-q$"#, options: .regularExpression) == nil {
                return nil
            }
        }
        return hasURL ? output : nil
    }

    private static func shellCommand(in arguments: [String]) -> String? {
        guard let flagIndex = arguments.firstIndex(where: { argument in
            argument == "--command"
                || (argument.hasPrefix("-") && argument.dropFirst().contains("c"))
        }) else { return nil }
        let commandIndex = arguments.index(after: flagIndex)
        guard arguments.indices.contains(commandIndex) else { return nil }
        let command = arguments[commandIndex...].joined(separator: " ")
        return command.isEmpty ? nil : command
    }

    /// Returns only concrete execution forms: a downloader piped into a shell,
    /// or a downloader command substitution used as the shell's `-c` program.
    private static func downloadToShellEvidence(in command: String) -> String? {
        let pipePattern = #"(?i)(?:^|\s)(?:/\S*/)?(?:curl|wget)\b[^|\n]*\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:/\S*/)?(?:sh|bash|zsh|ksh|csh|fish|dash)\b"#
        if let range = command.range(of: pipePattern, options: .regularExpression) {
            return String(command[range]).trimmingCharacters(in: .whitespacesAndNewlines)
        }

        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        let substitutionPattern = #"(?i)^(?:\$\(\s*|`\s*)(?:/\S*/)?(?:curl|wget)\b[^\n]*(?:\)|`)$"#
        if trimmed.range(of: substitutionPattern, options: .regularExpression) != nil {
            return trimmed
        }
        return nil
    }

    /// Keeps useful command evidence while removing common credential forms.
    static func redact(_ command: String) -> String {
        var result = command.replacingOccurrences(
            of: #"(?i)(https?://)[^/@\s]+@"#,
            with: "$1<redacted>@",
            options: .regularExpression
        )
        result = result.replacingOccurrences(
            of: #"(?i)(authorization:\s*(?:bearer|basic)\s+)[^\s'\"]+"#,
            with: "$1<redacted>",
            options: .regularExpression
        )
        result = result.replacingOccurrences(
            of: #"(?i)((?:token|api[_-]?key|password)=)[^&\s'\"]+"#,
            with: "$1<redacted>",
            options: .regularExpression
        )
        return String(result.prefix(2_048))
    }

    /// Defense-in-depth boundary shared by Core presentation and the extension.
    static func isProtectedSystemPath(_ path: String) -> Bool {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        if standardized == "/bin" || standardized.hasPrefix("/bin/") { return true }
        if standardized == "/sbin" || standardized.hasPrefix("/sbin/") { return true }
        if standardized == "/System" || standardized.hasPrefix("/System/") { return true }
        if standardized == "/usr" || standardized.hasPrefix("/usr/") {
            return !(standardized == "/usr/local" || standardized.hasPrefix("/usr/local/"))
        }
        return false
    }
}

// MARK: - Credential access

// A failed trust query must never authorize access. Retry transient failures
// sooner than definitive rejections, using a monotonic clock.
struct DistributionVerdict {
    let status: Int32
    let checkedAt: TimeInterval
    func cached(at now: TimeInterval) -> Bool? {
        if status == 0 { return true }
        let lifetime: TimeInterval = status == errSecCSReqFailed || status == errSecCSSignatureFailed
            || status == errSecCertificateRevoked ? 60 : 5
        return now >= checkedAt && now - checkedAt < lifetime ? false : nil
    }
}

/// Pure metadata-only classifier for credential-store access. The Endpoint
/// Security extension supplies identities that have already been validated by
/// SecCode; this type never opens a credential file or records its contents.
enum CredentialAccessPolicy {
    struct DeliveryProfile: Equatable, Sendable {
        let tier: String
        let severity: String
        let deliveryLevel: String
    }

    struct RecentHiddenPrompt: Equatable, Sendable {
        let chainKey: String
        let armedAt: Date
        let processPID: Int32
        let processPIDVersion: Int32

        func matchesFollowUp(
            chainKey: String,
            processPID: Int32,
            processPIDVersion: Int32,
            at now: Date,
            window: TimeInterval = 600
        ) -> Bool {
            guard self.chainKey == chainKey,
                  now >= armedAt,
                  now.timeIntervalSince(armedAt) <= window else { return false }
            return self.processPID != processPID
                || self.processPIDVersion != processPIDVersion
        }
    }

    struct ValidatedIdentity: Equatable, Sendable {
        let bundleID: String?
        let teamID: String?
        let signingValidated: Bool
        let isApplePlatform: Bool
    }

    /// Ordinary opens cannot produce a credential decision. Classify the target
    /// first, before allocating cdhash data or consulting identity caches. This
    /// gates credential identity work only, never the AUTH response or other rules.
    static func prepareIdentityForOpen(
        store: Store?,
        resolve: () -> ValidatedIdentity
    ) -> ValidatedIdentity? {
        guard store != nil else { return nil }
        return resolve()
    }

    enum Store: String, Equatable, Sendable {
        case browserCookies = "Browser cookies"
        case browserLogins = "Browser saved logins"
        case keychain = "macOS Keychain"
        case sshPrivateKey = "SSH private key"
        case cryptocurrencyWallet = "Cryptocurrency wallet"
        case browserWallet = "Browser wallet data"
        case cloudCredential = "Cloud service credentials"
        case messagingSession = "Messaging session"
        case notesData = "Notes data"
        case walletPass = "Wallet pass data"
        case passwordPrompt = "Hidden password prompt"
    }

    struct Finding: Equatable, Sendable {
        let title: String
        let reason: String
        let store: Store
        let tier: String
        let severity: String

        init(
            title: String,
            reason: String,
            store: Store,
            tier: String = "review",
            severity: String = "medium"
        ) {
            self.title = title
            self.reason = reason
            self.store = store
            self.tier = tier
            self.severity = severity
        }
    }

    /// Exact validated identities which legitimately handle credential stores.
    /// An identifier without the matching SecCode-derived signer never exempts
    /// access. Names, paths and bundle layout are deliberately not inputs.
    private static let trustedApplications: Set<String> = [
        "APPLE|com.apple.Safari",
        "APPLE|com.apple.SafariTechnologyPreview",
        "APPLE_PLATFORM|com.apple.backupd",
        "APPLE_PLATFORM|com.apple.Notes",
        "APPLE_PLATFORM|com.apple.Passbook",
        "EQHXZ8M8AV|com.google.Chrome",
        "43AQ936H96|org.mozilla.firefox",
        "2BUA8C4S2C|com.1password.1password"
    ]

    /// Apple launch services which legitimately own long-lived platform
    /// daemons. The caller must validate the code object first; an executable
    /// name or path alone never satisfies this policy.
    private static let appleLaunchServiceSigningIDs: Set<String> = [
        "com.apple.xpc.launchd",
        "com.apple.xpc.launchd_sim"
    ]

    static func isValidatedAppleLaunchService(
        signingID: String?,
        isValidatedAppleCode: Bool
    ) -> Bool {
        isValidatedAppleCode
            && signingID.map(appleLaunchServiceSigningIDs.contains) == true
    }

    static func shouldEvaluateOpen(
        isRead: Bool,
        isRegularFile: Bool,
        isBlocked: Bool,
        isApprovedStorageMetadataRead: Bool
    ) -> Bool {
        isRead && isRegularFile && !isBlocked && !isApprovedStorageMetadataRead
    }

    static func findingForOpen(
        path: String,
        responsibleIdentity: ValidatedIdentity?,
        actorIdentity: ValidatedIdentity? = nil,
        actorIdentityValidated: Bool = false,
        actorIsValidatedApplePlatform: Bool = false,
        actorIsOwnResponsibleProcess: Bool = false,
        actorParentIsLaunchd: Bool = false,
        actorParentIsValidatedAppleLaunchService: Bool = false,
        actorIsInterpreter: Bool = false,
        hasRecentKeychainCommand: Bool = false
    ) -> Finding? {
        guard let store = sensitiveStore(at: path) else { return nil }
        if store == .keychain {
            if hasRecentKeychainCommand {
                return Finding(
                    title: "Read a Keychain secret",
                    reason: "keychain_command_correlation",
                    store: .keychain,
                    tier: "protected",
                    severity: "critical"
                )
            }
            // A plain read by any cryptographically validated distribution
            // identity is routine. Destructive/copy operations are classified
            // separately and never use this exemption.
            return actorIdentityValidated ? nil : Finding(
                title: "Opened the macOS Keychain",
                reason: "credential_store_access",
                store: .keychain
            )
        }
        // Helpers and XPC services often have their own validated bundle ID
        // while the responsible process is the containing app. Either exact
        // SecCode identity may establish ownership; a path or display name
        // alone never can.
        let isValidatedSameTeamHelper = actorIdentity?.signingValidated == true
            && actorIdentity?.teamID.map { !$0.isEmpty && $0 == responsibleIdentity?.teamID } == true
        if ownsStore(path: path, identity: actorIdentity)
            || (isValidatedSameTeamHelper && ownsStore(path: path, identity: responsibleIdentity)) {
            return nil
        }
        return findingForOpen(
            store: store,
            responsibleIdentity: responsibleIdentity,
            actorIsValidatedApplePlatform: actorIsValidatedApplePlatform,
            actorIsOwnResponsibleProcess: actorIsOwnResponsibleProcess,
            actorParentIsLaunchd: actorParentIsLaunchd,
            actorParentIsValidatedAppleLaunchService: actorParentIsValidatedAppleLaunchService,
            actorIsInterpreter: actorIsInterpreter
        )
    }

    /// Returns true only when a SecCode-validated reader is accessing data in
    /// the standard per-bundle locations for its own exact bundle identifier.
    /// Paths and display names never establish identity by themselves.
    /// Nick's validated scanner may inspect browser stores without exempting
    /// unrelated same-team programs, credential writes, or private keys.
    static func isNickBrowserScan(identity: ValidatedIdentity?, store: Store?, readOnly: Bool) -> Bool {
        guard readOnly, let identity, identity.signingValidated,
              identity.bundleID == "com.ehsanazish.nick", identity.teamID == "UXGW5V3BY6"
        else { return false }
        return store == .browserCookies || store == .browserLogins
    }

    struct KnownStoreOwner: Sendable {
        let teamID: String
        let profileDirectories: [[String]]
    }

    /// One identity definition for both product aliases and bundle-named stores.
    /// A different valid signer may claim a bundle ID, but not this ownership.
    static let knownStoreOwners: [String: KnownStoreOwner] = [
        "net.whatsapp.WhatsApp": .init(teamID: "57T9237FN3", profileDirectories: []),
        "com.google.Chrome": .init(teamID: "EQHXZ8M8AV", profileDirectories: [["Google", "Chrome"]]),
        "com.openai.chat": .init(teamID: "2DC432GLL2", profileDirectories: [["ChatGPT"], ["Codex"]]),
        "com.openai.codex": .init(teamID: "2DC432GLL2", profileDirectories: [["ChatGPT"], ["Codex"]]),
        "com.anthropic.claudefordesktop": .init(teamID: "Q6L2SF6YDW", profileDirectories: [["Claude"]]),
        "com.tinyspeck.slackmacgap": .init(teamID: "BQR82RBBHL", profileDirectories: [["Slack"]])
    ]

    /// Observation only, after authorization. A validated embedded helper may
    /// open cookie layouts owned by its validated, same-team containing app.
    /// Store aliases and expected teams come only from the owner table above.
    static func isRoutineOwnedHelperCookieOpen(
        path: String,
        actorPath: String,
        actor: ValidatedIdentity,
        actorUID: UInt32,
        fileUID: UInt32,
        homeDirectory: (UInt32) -> String?,
        validatedContainingApp: (String) -> ValidatedIdentity?
    ) -> Bool {
        guard actor.signingValidated, actor.bundleID?.isEmpty == false,
              let team = actor.teamID, actorUID != 0, actorUID == fileUID,
              path.hasPrefix("/"), path == ESCallbackPath.normalize(path),
              sensitiveStore(at: path) == .browserCookies,
              let bundle = containingAppForEmbeddedHelper(actorPath),
              let home = homeDirectory(actorUID), home != "/", home.hasPrefix("/"),
              home == ESCallbackPath.normalize(home) else { return false }
        // Reject unrelated profiles before doing a containing-app validation.
        let candidates = knownStoreOwners.filter { id, owner in
            owner.teamID == team && isOwnedCookiePath(path, home: home, bundleID: id, owner: owner)
        }
        guard !candidates.isEmpty, let app = validatedContainingApp(bundle),
              app.signingValidated, app.teamID == team, let id = app.bundleID,
              let owner = candidates[id], owner.teamID == app.teamID else { return false }
        return true
    }

    private static func containingAppForEmbeddedHelper(_ path: String) -> String? {
        guard path.hasPrefix("/"), path == ESCallbackPath.normalize(path) else { return nil }
        let parts = path.split(separator: "/").map(String.init)
        let helper = parts.count - 4
        guard helper >= 3, parts[helper].hasSuffix(".app"),
              parts[helper + 1] == "Contents", parts[helper + 2] == "MacOS" else { return nil }
        // Standard nested helper bundles, including helpers in framework trees.
        // Do not infer a containing app from a similarly named sibling path.
        for index in stride(from: helper - 3, through: 0, by: -1) {
            if parts[index].hasSuffix(".app"), parts[index + 1] == "Contents",
               ["Frameworks", "Helpers"].contains(parts[index + 2]) {
                return "/" + parts[...index].joined(separator: "/")
            }
        }
        return nil
    }

    private static func isOwnedCookiePath(
        _ path: String, home: String, bundleID: String, owner: KnownStoreOwner
    ) -> Bool {
        let library = home + "/Library/"
        let container = library + "Containers/" + bundleID + "/Data/Library/Cookies/"
        // Lexical match only: URL(fileURLWithPath:) may infer directory metadata.
        // Keep this check free of filesystem work before the helper cache lookup.
        if path.hasPrefix(container) {
            let name = path.dropFirst(container.count)
            if name == "Cookies" || name.split(separator: ".", omittingEmptySubsequences: false)
                .elementsEqual(["Cookies", "binarycookies"]) { return true }
        }
        let roots = owner.profileDirectories.map { library + "Application Support/" + $0.joined(separator: "/") + "/" }
            + [library + "Application Support/" + bundleID + "/", library + "HTTPStorages/" + bundleID + "/"]
        for root in roots where path.hasPrefix(root) {
            var relative = Array(path.dropFirst(root.count).split(separator: "/"))
            if relative.first == "Partitions", relative.count >= 3, !relative[1].hasPrefix(".") {
                relative.removeFirst(2)
            } else if let first = relative.first {
                let profileNumber = first.hasPrefix("Profile ") ? first.dropFirst(8) : Substring()
                let standardProfile = ["Default", "Guest Profile", "System Profile"].contains(String(first))
                    || (!profileNumber.isEmpty && profileNumber.utf8.allSatisfy { (48...57).contains($0) })
                if standardProfile { relative.removeFirst() }
            }
            if relative.elementsEqual(["Cookies"]) || relative.elementsEqual(["Network", "Cookies"]) { return true }
        }
        return false
    }

    static func ownsStore(path: String, identity: ValidatedIdentity?) -> Bool {
        guard let identity,
              identity.signingValidated,
              let bundleID = identity.bundleID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !bundleID.isEmpty else { return false }
        let components = ["/"] + ESCallbackPath.normalize(path).split(separator: "/").map(String.init)
        func containsSequence(_ sequence: [String]) -> Bool {
            guard components.count >= sequence.count else { return false }
            return (0...(components.count - sequence.count)).contains { offset in
                Array(components[offset..<(offset + sequence.count)]) == sequence
            }
        }
        // Known product identities must qualify before either the product-name
        // alias or the generic bundle-ID path can establish ownership.
        if let owner = knownStoreOwners[bundleID] {
            guard identity.teamID == owner.teamID else { return false }
            if owner.profileDirectories.contains(where: {
                containsSequence(["Library", "Application Support"] + $0)
            }) {
                return true
            }
        }
        return containsSequence(["Library", "Containers", bundleID])
            || containsSequence(["Library", "HTTPStorages", bundleID])
            || containsSequence(["Library", "Application Support", bundleID])
    }

    static func findingForOpen(
        store: Store,
        responsibleIdentity: ValidatedIdentity?,
        actorIsValidatedApplePlatform: Bool = false,
        actorIsOwnResponsibleProcess: Bool = false,
        actorParentIsLaunchd: Bool = false,
        actorParentIsValidatedAppleLaunchService: Bool = false,
        actorIsInterpreter: Bool = false
    ) -> Finding? {
        if actorIsValidatedApplePlatform,
           (actorParentIsLaunchd || actorParentIsValidatedAppleLaunchService),
           !actorIsInterpreter {
            return nil
        }
        guard !isTrustedCredentialApplication(responsibleIdentity) else {
            return nil
        }
        return Finding(
            title: behaviorTitle(for: store),
            reason: "credential_store_access",
            store: store
        )
    }

    static func sshAddFinding(arguments: [String], keyPath: String, actorUID: UInt32,
                              fileUID: UInt32, actorIsAppleSSHAdd: Bool) -> Finding? {
        guard actorIsAppleSSHAdd, actorUID != 0, actorUID == fileUID,
              sensitiveStore(at: keyPath) == .sshPrivateKey else { return nil }
        let operands = Array(arguments.dropFirst())
        guard operands == [keyPath] || operands == ["--apple-use-keychain", keyPath] else { return nil }
        return Finding(title: "Added an SSH key to the authentication agent",
                       reason: "ssh_agent_authentication", store: .sshPrivateKey,
                       tier: "observed", severity: "info")
    }

    static func gitSSHSigningFinding(
        arguments: [String], keyPath: String, actorUID: UInt32, fileUID: UInt32,
        actorIsAppleKeygen: Bool, parentIsAppleGit: Bool
    ) -> Finding? {
        guard actorIsAppleKeygen, parentIsAppleGit, actorUID != 0, actorUID == fileUID,
              sensitiveStore(at: keyPath) == .sshPrivateKey else { return nil }
        // Git may derive the public identity before signing when configured
        // with a private-key path. Standalone key extraction never qualifies.
        if Array(arguments.dropFirst()) == ["-y", "-f", keyPath] {
            return Finding(title: "Read the public key identity for Git signing",
                           reason: "ssh_git_signing", store: .sshPrivateKey,
                           tier: "observed", severity: "info")
        }
        guard arguments.count == 7 || (arguments.count == 8 && arguments[7].hasPrefix("/")),
              Array(arguments[1...5]) == ["-Y", "sign", "-n", "git", "-f"],
              arguments[6] == keyPath else { return nil }
        return Finding(title: "Opened an SSH private key for Git signing",
                       reason: "ssh_git_signing", store: .sshPrivateKey,
                       tier: "observed", severity: "info")
    }

    static func gitSSHTransportFinding(
        arguments: [String], keyPath: String, actorUID: UInt32, fileUID: UInt32,
        actorIsAppleSSH: Bool, parentIsAppleGit: Bool
    ) -> Finding? {
        guard actorIsAppleSSH, parentIsAppleGit, actorUID != 0, actorUID == fileUID,
              sensitiveStore(at: keyPath) == .sshPrivateKey else { return nil }
        var transport = arguments.dropFirst()
        if transport.prefix(2).elementsEqual(["-o", "SendEnv=GIT_PROTOCOL"]) {
            transport = transport.dropFirst(2)
        }
        if transport.first == "-i" {
            guard transport.dropFirst().first == keyPath else { return nil }
            transport = transport.dropFirst(2)
        } else {
            let key = URL(fileURLWithPath: keyPath)
            guard key.deletingLastPathComponent().lastPathComponent == ".ssh",
                  ["id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"]
                    .contains(key.lastPathComponent) else { return nil }
        }
        guard transport.count == 2, let host = transport.first, !host.isEmpty,
              !host.hasPrefix("-"), let command = transport.last,
              ["git-upload-pack ", "git-receive-pack ", "git-upload-archive "]
                .contains(where: command.hasPrefix) else { return nil }
        return Finding(title: "Opened an SSH private key for Git authentication",
                       reason: "ssh_git_authentication", store: .sshPrivateKey,
                       tier: "observed", severity: "info")
    }

    static func findingForKeychainTransfer() -> Finding {
        Finding(
            title: "Copied the macOS Keychain",
            reason: "keychain_store_transfer",
            store: .keychain,
            tier: "protected",
            severity: "critical"
        )
    }

    /// A user-space copy can start as a regular read with no copy authorization.
    /// Restrict this early decision to the login database, never the whole directory.
    /// The caller supplies a kernel-resolved regular-file read and a signed enforcement gate.
    static func denyLoginKeychainRead(
        path: String, actorUID: uid_t, ownerUID: uid_t, writeCapable: Bool,
        trustedReader: Bool, explicitlyAllowed: Bool, ruleEnabled: @autoclosure () -> Bool
    ) -> Bool {
        guard actorUID != 0, actorUID == ownerUID, !writeCapable,
              !trustedReader, !explicitlyAllowed else { return false }
        let lower = path.lowercased()
        guard lower.hasSuffix("/library/keychains/login.keychain-db")
           || lower.hasSuffix("/library/keychains/login.keychain") else { return false }
        return ruleEnabled()
    }

    static func shouldReportKeychainTransfer(
        sourcePath: String,
        destinationPath: String,
        actorIsValidatedApplePlatform: Bool = false,
        actorParentIsLaunchd: Bool = false
    ) -> Bool {
        guard sensitiveStore(at: sourcePath) == .keychain else { return false }
        // Atomic database maintenance commonly clones, exchanges, or renames
        // files inside a Keychains directory. A credential transfer requires
        // the destination to leave every system or per-user Keychains folder.
        // The validated daemon condition is retained explicitly so this policy
        // never turns a process name into trust evidence.
        if isInsideKeychainsDirectory(destinationPath) {
            if actorIsValidatedApplePlatform && actorParentIsLaunchd { return false }
            return false
        }
        return true
    }

    static func findingForKeychainCorrelation() -> Finding {
        Finding(
            title: "Read a Keychain secret after a hidden password prompt",
            reason: "keychain_command_correlation",
            store: .keychain,
            tier: "protected",
            severity: "critical"
        )
    }

    static func armsKeychainCorrelation(reason: String) -> Bool {
        reason == "hidden_password_prompt"
    }

    /// Retain operation flags only; command arguments can contain secret values.
    static func keychainCommandEvidence(arguments: [String]) -> [String: String] {
        guard let index = arguments.firstIndex(of: "dump-keychain") else { return [:] }
        let flags = arguments.dropFirst(index + 1).filter { $0.hasPrefix("-") }
            .flatMap { $0.dropFirst() }
        return ["credentialOperation": "dump-keychain",
                "keychainDecryptRequested": String(flags.contains("d")),
                "keychainRawRequested": String(flags.contains("r")),
                "keychainInteractiveRequested": String(flags.contains("i"))]
    }

    static func findingForExec(
        executablePath: String,
        arguments: [String],
        responsibleIdentity: ValidatedIdentity?
    ) -> Finding? {
        let executable = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        let loweredCommand = arguments.joined(separator: " ").lowercased()
        let normalizedCommand = loweredCommand
            .split(whereSeparator: { $0.isWhitespace })
            .joined(separator: " ")
        if executable == "osascript",
           (normalizedCommand.range(of: #"display\s*dialog"#, options: .regularExpression) != nil
                && normalizedCommand.range(of: #"hidden\s*answer"#, options: .regularExpression) != nil
            || normalizedCommand.range(
                of: #"display\s*dialog.*hidden\s*answer\s*:\s*true"#,
                options: .regularExpression
            ) != nil) {
            return Finding(
                title: "Hidden password prompt needs review",
                reason: "hidden_password_prompt",
                store: .passwordPrompt
            )
        }

        guard executable == "security" else { return nil }
        let lowered = arguments.map { $0.lowercased() }
        let safeStorage = isBrowserSafeStorageRead(arguments: arguments)
        let requestsSecretValue = lowered.contains { argument in
            guard argument.hasPrefix("-") else { return false }
            return argument.dropFirst().contains("w")
        }
        // Safe Storage keys unlock browser credentials. They stay loud even
        // when the initiating chain is otherwise validated or trusted.
        if lowered.contains("find-generic-password"), requestsSecretValue, safeStorage {
            return Finding(
                title: "Browser Safe Storage key read needs review",
                reason: "keychain_secret_read",
                store: .keychain,
                tier: "review",
                severity: "high"
            )
        }
        guard !isTrustedCredentialApplication(responsibleIdentity) else { return nil }
        if lowered.contains("dump-keychain") {
            return Finding(title: "Keychain dump command needs review", reason: "keychain_dump", store: .keychain)
        }
        if lowered.contains("find-generic-password"), requestsSecretValue {
            return Finding(
                title: "Keychain secret read needs review",
                reason: "keychain_secret_read",
                store: .keychain,
                tier: "review",
                severity: "medium"
            )
        }
        return nil
    }

    static func deliveryProfile(
        for finding: Finding,
        actorIdentityValidated: Bool,
        responsibleChainValidated: Bool
    ) -> DeliveryProfile {
        let validatedRoutineSecretRead = finding.reason == "keychain_secret_read"
            && finding.severity != "high"
            && actorIdentityValidated
            && responsibleChainValidated
        return DeliveryProfile(
            tier: finding.tier,
            severity: validatedRoutineSecretRead ? "info" : finding.severity,
            deliveryLevel: validatedRoutineSecretRead ? "inform" : "interrupt"
        )
    }

    static func isBrowserSafeStorageRead(arguments: [String]) -> Bool {
        let browserServices = [
            "chrome safe storage", "brave safe storage", "edge safe storage",
            "arc safe storage", "opera safe storage", "vivaldi safe storage",
            "chromium safe storage"
        ]
        return arguments.contains { argument in
            let normalized = argument
                .trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            return browserServices.contains(normalized)
        }
    }

    private static func isTrustedCredentialApplication(_ identity: ValidatedIdentity?) -> Bool {
        guard let identity, identity.signingValidated, let bundleID = identity.bundleID else { return false }
        let signer = identity.isApplePlatform ? "APPLE_PLATFORM"
            : (identity.teamID == "APPLE" ? "APPLE" : (identity.teamID ?? ""))
        return trustedApplications.contains("\(signer)|\(bundleID)")
    }

    static func behaviorTitle(for store: Store) -> String {
        switch store {
        case .browserCookies: "Opened browser cookies"
        case .browserLogins: "Opened saved browser logins"
        case .keychain: "Read a Keychain secret"
        case .sshPrivateKey: "Opened an SSH private key"
        case .cryptocurrencyWallet: "Opened cryptocurrency wallet data"
        case .browserWallet: "Opened browser wallet data"
        case .cloudCredential: "Opened cloud credentials"
        case .messagingSession: "Opened a messaging session"
        case .notesData: "Opened Notes data"
        case .walletPass: "Opened Wallet passes"
        case .passwordPrompt: "Requested a hidden password"
        }
    }

    static func isInsideKeychainsDirectory(_ rawPath: String) -> Bool {
        let components = ESCallbackPath.normalize(rawPath).split(separator: "/").map { $0.lowercased() }
        guard let library = components.lastIndex(of: "library"),
              components.indices.contains(library + 1) else { return false }
        return components[library + 1] == "keychains"
    }

    static func sensitiveStore(at rawPath: String) -> Store? {
        let path = ESCallbackPath.normalize(rawPath)
        let lower = path.lowercased()
        if lower.hasSuffix("/cookies.binarycookies") || lower.hasSuffix("/cookies")
            || lower.contains("/cookies.sqlite") {
            return .browserCookies
        }
        if lower.hasSuffix("/login data") || lower.hasSuffix("/logins.json")
            || lower.hasSuffix("/key4.db") || lower.hasSuffix("/form values")
            || lower.hasSuffix("/autofillcorrections.db") {
            return .browserLogins
        }
        if lower.hasSuffix("/login.keychain-db") || lower.contains("/library/keychains/") {
            return .keychain
        }
        if lower.contains("/.ssh/"), !lower.hasSuffix(".pub"),
           !lower.hasSuffix("/known_hosts"), !lower.hasSuffix("/config"),
           ESCallbackPath.basename(lower).hasPrefix("id_") {
            return .sshPrivateKey
        }
        let walletMarkers = [
            "/library/application support/bitcoin/wallets/",
            "/library/application support/electrum/wallets/",
            "/library/application support/exodus/exodus.wallet/",
            "/library/application support/ethereum/keystore/"
        ]
        if walletMarkers.contains(where: lower.contains) { return .cryptocurrencyWallet }
        let browserWalletMarkers = [
            "/local extension settings/nkbihfbeogaeaoehlefnkodbefgpgknn/", // MetaMask
            "/local extension settings/bfhbdbfipfhmdofhnjickppdijkgdjlp/", // Phantom
            "/local extension settings/hnfanknocfeofbddgcijnmhnfnkdnaad/"  // Coinbase Wallet
        ]
        if browserWalletMarkers.contains(where: lower.contains) { return .browserWallet }

        let cloudCredentialPaths = [
            "/.aws/credentials",
            "/.config/gcloud/credentials.db",
            "/.config/gcloud/application_default_credentials.json",
            "/.kube/config",
            "/.docker/config.json"
        ]
        if cloudCredentialPaths.contains(where: lower.hasSuffix) { return .cloudCredential }
        if lower.contains("/telegram desktop/tdata/") { return .messagingSession }
        if lower.contains("/group.com.apple.notes/")
            && (lower.hasSuffix("/notestore.sqlite") || lower.contains("/notestore.sqlite-")) {
            return .notesData
        }
        if lower.contains("/library/passes/") || lower.hasSuffix(".pkpass") { return .walletPass }
        return nil
    }
}

/// Correlates the ordinary OPEN + CREATE/WRITE sequence used by tools which
/// copy bytes in user space instead of asking the kernel for COPYFILE/CLONE.
/// Process-instance identity prevents PID reuse from joining unrelated I/O.
final class KeychainTransferFallbackTracker: @unchecked Sendable {
    struct PendingRead: Equatable, Sendable {
        let sourcePath: String
        let recordedAt: Date
    }
    private let lock = NSLock()
    private var reads: [ProcessInstanceIdentity: PendingRead] = [:]
    private var lastPrune = Date.distantPast
    private var evicted: UInt64 = 0
    let window: TimeInterval
    let capacity: Int
    init(window: TimeInterval = 30, capacity: Int = 4096) {
        precondition(capacity > 0)
        self.window = window; self.capacity = capacity
    }
    @discardableResult
    func recordRead(sourcePath: String, process: ProcessInstanceIdentity, at date: Date) -> PendingRead? {
        guard CredentialAccessPolicy.sensitiveStore(at: sourcePath) == .keychain else { return nil }
        return lock.withLock {
            prune(at: date)
            if reads[process] == nil, reads.count >= capacity,
               let oldest = reads.min(by: { $0.value.recordedAt < $1.value.recordedAt })?.key {
                reads.removeValue(forKey: oldest); evicted &+= 1
            }
            let pending = PendingRead(sourcePath: sourcePath, recordedAt: date)
            reads[process] = pending
            return pending
        }
    }
    func pendingReadForExternalClose(destinationPath: String, process: ProcessInstanceIdentity, at date: Date) -> PendingRead? {
        lock.withLock {
            prune(at: date)
            guard !CredentialAccessPolicy.isInsideKeychainsDirectory(destinationPath),
                  let pending = reads[process], date >= pending.recordedAt,
                  date.timeIntervalSince(pending.recordedAt) <= window else { return nil }
            return pending
        }
    }
    func cancel(process: ProcessInstanceIdentity) { lock.withLock { _ = reads.removeValue(forKey: process) } }
    func cancel(process: ProcessInstanceIdentity, sourcePath: String) {
        lock.withLock { if reads[process]?.sourcePath == sourcePath { reads.removeValue(forKey: process) } }
    }
    func latestRead(process: ProcessInstanceIdentity, sourcePath: String) -> PendingRead? {
        lock.withLock { reads[process]?.sourcePath == sourcePath ? reads[process] : nil }
    }
    @discardableResult
    func cancelIfMatching(process: ProcessInstanceIdentity, pending: PendingRead) -> Bool {
        lock.withLock {
            guard reads[process] == pending else { return false }
            reads.removeValue(forKey: process); return true
        }
    }
    func hasPendingRead(process: ProcessInstanceIdentity, matching pending: PendingRead) -> Bool {
        lock.withLock { reads[process] == pending }
    }
    func diagnosticSnapshot() -> [String: Any] {
        lock.withLock { ["pendingProcesses": reads.count, "capacity": capacity, "capacityEvictions": evicted] }
    }
    private func prune(at date: Date) {
        guard date.timeIntervalSince(lastPrune) >= 1 || date < lastPrune else { return }
        lastPrune = date
        reads = reads.filter { date >= $0.value.recordedAt && date.timeIntervalSince($0.value.recordedAt) <= window }
    }
}

/// Content proof for user-space keychain copies which appear to Endpoint
/// Security as ordinary OPEN + CREATE/WRITE + CLOSE events. Callers obtain the
/// bounded samples off the ES callback thread.
enum KeychainTransferContentPolicy {
    private static let keychainMagic = Data("kych".utf8)
    private static let sqliteMagic = Data("SQLite format 3\0".utf8)

    static func isVerifiedTransfer(
        sourcePrefix: Data,
        sourceSize: UInt64,
        destinationPrefix: Data,
        destinationSize: UInt64
    ) -> Bool {
        if destinationPrefix.starts(with: keychainMagic) {
            return true
        }
        guard sourcePrefix.starts(with: sqliteMagic),
              sourceSize == destinationSize,
              !sourcePrefix.isEmpty,
              sourcePrefix.count == destinationPrefix.count
        else { return false }
        return SHA256.hash(data: sourcePrefix) == SHA256.hash(data: destinationPrefix)
    }
}
