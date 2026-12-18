// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import EndpointSecurity
import Foundation
import Darwin
import os

// MARK: - ESEventHandler

/// Receives raw `es_message_t` events from the ES client, makes allow/deny
/// decisions, and forwards typed `ESEvent` values to the container app via XPC.
///
/// **Phase 2 detection strategy — cache-first blocking:**
///
/// 1. `NOTIFY_CLOSE` (modified) → async SHA-256 scan → populate `ScanCache`
/// 2. `AUTH_EXEC` / `AUTH_OPEN` / `AUTH_MMAP` → cache lookup → deny if threat
///
/// First execution of a file that has never been seen before is **allowed**;
/// a background scan runs immediately and the cache is populated so all
/// subsequent executions are checked. Phase 4 ML closes this first-execution gap.
///
/// **Threading rule:**
/// - `handle(message:)` is called on the ES-internal serial queue.
/// - ALL data is extracted from `message` synchronously before returning.
/// - `esClient?.respond(to:allow:)` is called synchronously.
/// - Only value-typed copies are passed to `dispatchQueue.async` blocks —
///   the `UnsafePointer<es_message_t>` is NEVER captured in an async closure.
final class ESEventHandler {

    // MARK: - Dependencies

    weak var xpcServer: ESXPCServer?
    weak var esClient: EndpointSecurityClient?

    /// Injected by `main.swift` after construction.
    var fileScanner: FileScanner?

    /// Phase 3 — automated threat response.
    var remediationEngine: RemediationEngine?

    /// Phase 3 — file integrity monitoring.
    var fileIntegrityMonitor: FileIntegrityMonitor?

    /// Phase 4 — per-process behavioural timeline analysis.
    var behaviorTracker: BehaviorTracker?

    /// Phase 4 — ransomware-specific heuristics + canary monitoring.
    var ransomwareDetector: RansomwareDetector?

    /// Phase 5 — TCC privacy permission monitoring.
    var privacyGuard: PrivacyGuard?

    /// Phase 5 — external/removable media scanning.
    var usbScanner: USBScanner?

    /// Phase 6 — process genealogy tracker.
    var processTree: ProcessTree?

    /// Phase 6 — email attachment monitor.
    var emailAttachmentMonitor: EmailAttachmentMonitor?

    /// Phase 6 — tamper protection for Nick's own files.
    var tamperProtection: TamperProtection?
    var updateLeaseManager: NickUpdateLeaseManager?
    var intentionalAppExitRegistry: IntentionalAppExitRegistry?

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "EventHandler"
    )

    /// Offloads scanning and XPC delivery off the ES callback queue.
    let dispatchQueue = DispatchQueue(
        label: "com.ehsanazish.nick.NickExtension.eventhandler",
        qos: .userInitiated,
        autoreleaseFrequency: .workItem
    )

    private var credentialDenials = CredentialDenialBatch()
    private let encoder = JSONEncoder()
    private let interactivePipelinePolicy = InteractiveShellPipelinePolicy()
    var processPipeEvidenceProvider: @Sendable (Int32) -> ProcessPipeResolver.Evidence = {
        ProcessPipeResolver.evidence(pid: $0)
    }
    private let credentialReportLock = NSLock()
    private struct CredentialFindingReportKey: Hashable {
        let observation: CredentialObservationGate.Key
        let reason: String
    }
    private var lastCredentialReport: [CredentialFindingReportKey: Date] = [:]
    private var recentKeychainCommands: [String: CredentialAccessPolicy.RecentHiddenPrompt] = [:]
    private let keychainTransferFallback = KeychainTransferFallbackTracker()
    private let credentialObservationGate = CredentialObservationGate()
    private let helperContainingAppCache = HelperContainingAppCache()
    private let updaterRenameDiagnostics = UpdaterRenameDiagnostics()
    var updaterRenameDiagnosticSnapshot: [String: UInt64] { updaterRenameDiagnostics.snapshot() }
    var credentialObservationDiagnostics: [String: Any] {
        ["admission": credentialObservationGate.snapshot(), "keychainCorrelation": keychainTransferFallback.diagnosticSnapshot(),
         "attribution": SecCodeResponsibleProcessIdentityResolver.shared.diagnosticSnapshot(),
         "helperContainingApp": helperContainingAppCache.diagnosticSnapshot()]
    }
    private let tccEventLock = NSLock()
    private var recentTCCEvents: [String: Date] = [:]
    private static let credentialReportWindow: TimeInterval = 60

    // MARK: - Public Entry Point

    func handle(message: UnsafePointer<es_message_t>, deferredResponse: ((Bool) -> Bool)? = nil) {
        autoreleasepool { handleWithinPool(message: message, deferredResponse: deferredResponse) }
    }

    private func handleWithinPool(message: UnsafePointer<es_message_t>, deferredResponse: ((Bool) -> Bool)?) {
        @discardableResult
        func respond(to message: UnsafePointer<es_message_t>, allow: Bool) -> Bool {
            if let deferredResponse { return deferredResponse(allow) }
            return esClient?.respond(to: message, allow: allow) == true
        }
        ESCallbackSafetyGuard.enter()
        defer { ESCallbackSafetyGuard.leave() }
        var msg = message.pointee

        // --- Extract process info synchronously (pointer only valid here) ---
        let process     = msg.process.pointee
        let processPath = esString(process.executable.pointee.path)
        let actorAuditToken = process.audit_token
        let pid         = audit_token_to_pid(actorAuditToken)
        let parentPid   = audit_token_to_pid(process.parent_audit_token)
        let responsiblePid = audit_token_to_pid(process.responsible_audit_token)
        if msg.event_type == ES_EVENT_TYPE_AUTH_EXEC || msg.event_type == ES_EVENT_TYPE_NOTIFY_EXEC {
            rememberAttributionImage(msg.event.exec.target.pointee)
        }
        // Never query another process from the ES callback queue. A process can
        // be suspended in AUTH_EXEC while the same queue is expected to answer
        // that authorization, turning getpgid/proc_pidinfo into a deadlock.
        // All of this identity is already supplied atomically by EndpointSecurity.
        let processGroupID = process.group_id > 0 ? process.group_id : pid
        let processIdentity = ProcessInstanceIdentity(
            pid: pid,
            startSeconds: msg.version >= 3 ? UInt64(process.start_time.tv_sec) : 0,
            startMicroseconds: msg.version >= 3 ? UInt64(process.start_time.tv_usec) : 0,
            pidVersion: Int32(audit_token_to_pidversion(process.audit_token)),
            processGroupID: process.group_id,
            sessionID: UInt32(process.session_id)
        )
        let tamperActorIdentity = TamperActorIdentity(
            teamID: esOptionalString(process.team_id),
            signingID: esOptionalString(process.signing_id),
            codesigningFlags: process.codesigning_flags,
            isPlatformBinary: process.is_platform_binary
        )

        func renameBurstScope(for destination: String) -> BehaviorTracker.RenameBurstScope {
            let renameLineage: String
            if responsiblePid > 1 {
                renameLineage = "responsible:\(responsiblePid)"
            } else if processGroupID > 1 {
                renameLineage = "process-group:\(processGroupID):session:\(processIdentity.sessionID)"
            } else {
                renameLineage = "parent:\(parentPid):session:\(processIdentity.sessionID)"
            }
            return BehaviorTracker.RenameBurstScope(
                lineage: renameLineage,
                destinationDirectory: (destination as NSString).deletingLastPathComponent
            )
        }

        switch msg.event_type {

        // MARK: AUTH_SIGNAL — protect Nick processes from hostile termination

        case ES_EVENT_TYPE_AUTH_SIGNAL:
            let signalEvent = msg.event.signal
            let signalNumber = Int32(signalEvent.sig)
            let target = signalEvent.target.pointee
            let targetPID = audit_token_to_pid(target.audit_token)
            let targetPath = esString(target.executable.pointee.path)
            let targetIdentity = TamperActorIdentity(
                teamID: esOptionalString(target.team_id),
                signingID: esOptionalString(target.signing_id),
                codesigningFlags: target.codesigning_flags,
                isPlatformBinary: target.is_platform_binary
            )
            let effectiveSender = (msg.version >= 9 ? signalEvent.instigator : nil)?.pointee ?? process
            let senderPID = audit_token_to_pid(effectiveSender.audit_token)
            let senderPath = esString(effectiveSender.executable.pointee.path)
            let senderIdentity = TamperActorIdentity(
                teamID: esOptionalString(effectiveSender.team_id),
                signingID: esOptionalString(effectiveSender.signing_id),
                codesigningFlags: effectiveSender.codesigning_flags,
                isPlatformBinary: effectiveSender.is_platform_binary
            )
            // ES fields are kernel-authored and safe on the callback queue.
            // Full SecCode validation is never performed while an AUTH reply is
            // outstanding.
            let senderNickValidated = senderIdentity.isValidIdentitySignature
                && senderIdentity.teamID == TamperProtectionPolicy.nickTeamID
                && [TamperProtectionPolicy.nickMaintenanceSigningIDs,
                    TamperProtectionPolicy.nickLeasedUpdateSigningIDs]
                    .contains { ids in
                        senderIdentity.signingID.map(ids.contains) == true
                    }
            let deadlineExpired = mach_absolute_time() >= msg.deadline
            let deny = !deadlineExpired && fileScanner?.allowsAnyBlocking != false
                && NickSignalProtectionPolicy.shouldDeny(
                signal: signalNumber,
                targetIdentity: targetIdentity,
                senderIdentity: senderIdentity,
                senderNickIdentityValidated: senderNickValidated
            )
            let responseAccepted = respond(to: message, allow: !deny) == true
            if deny && responseAccepted {
                dispatchQueue.async { [weak self] in
                    let event = ESEvent(
                        eventType: .notifyWrite,
                        processPath: senderPath,
                        pid: senderPID,
                        parentPid: parentPid,
                        filePath: targetPath,
                        decision: .deny,
                        threat: .init(
                            threatName: signalNumber == SIGSTOP
                                ? "Attempt to suspend Nick protection was blocked"
                                : "Attempt to interrupt Nick protection was blocked",
                            threatFamily: "tamper",
                            isCodeSigned: senderIdentity.isValidIdentitySignature,
                            teamID: senderIdentity.teamID,
                            signingID: senderIdentity.signingID,
                            metadata: [
                                "signal": String(signalNumber),
                                "targetPID": String(targetPID),
                                "senderPID": String(senderPID),
                                "senderPath": senderPath,
                                "reason": "nick_signal_denied"
                            ]
                        )
                    )
                    self?.reportThreat(event, actorInstance: processIdentity)
                }
            }

        // MARK: AUTH_EXEC — block known-bad binaries on execution

        case ES_EVENT_TYPE_AUTH_EXEC:
            let target      = msg.event.exec.target.pointee
            let targetPath  = esString(target.executable.pointee.path)
            let targetIdentity = FileIdentity(stat: target.executable.pointee.stat)
            let targetTeamID = esOptionalString(target.team_id)
            let targetSigningID = esOptionalString(target.signing_id)
            let responsiblePID = audit_token_to_pid(target.responsible_audit_token)
            let execArguments: [String] = withUnsafePointer(to: &msg.event.exec) { event in
                (0..<es_exec_arg_count(event)).map { esString(es_exec_arg(event, $0)) }
            }
            // CS_VALID alone is not identity: every arm64 binary is at least
            // ad-hoc signed. Only platform binaries and Team-ID signatures
            // count as a trusted signer.
            let trustedSigner = ExecutionTrustPolicy.hasTrustedSigner(
                codesigningFlags: target.codesigning_flags,
                isPlatformBinary: target.is_platform_binary,
                teamID: esOptionalString(target.team_id)
            )

            // A plain cp can copy through read/write without AUTH_COPYFILE.
            // Intercept the unambiguous absolute, two-operand form at launch.
            if targetPath == "/bin/cp", target.is_platform_binary,
               targetSigningID == "com.apple.cp", audit_token_to_euid(target.audit_token) != 0,
               execArguments.count == 3,
               execArguments[1].hasPrefix("/"), execArguments[2].hasPrefix("/"),
               fileScanner?.allowsStrictRule("keychain_store_transfer") == true {
                let source = ESCallbackPath.normalize(execArguments[1])
                let destination = ESCallbackPath.normalize(execArguments[2])
                if CredentialAccessPolicy.shouldReportKeychainTransfer(
                    sourcePath: source, destinationPath: destination
                ) {
                    if respond(to: message, allow: false) == true {
                        let event = ESEvent(
                            eventType: .authExec, processPath: targetPath, pid: pid,
                            parentPid: parentPid, filePath: source, decision: .deny,
                            threat: .init(
                                threatName: "Blocked a Keychain copy", threatFamily: "credential-access",
                                metadata: ["rule": "keychain_store_transfer", "ruleTier": "protected",
                                           "detectionKind": "credential-access", "credentialStore": "macOS Keychain",
                                           "credentialOperation": "exec-copy", "credentialDestination": destination]
                            )
                        )
                        dispatchQueue.async { [weak self] in self?.reportThreat(event) }
                    }
                    break
                }
            }

            // AUTH callbacks have a strict deadline. Only consult the in-memory
            // cache before responding; hashing, behavioural analysis and XPC
            // delivery must never hold up process launch.
            let cached   = fileScanner?.cache.lookup(path: targetPath, identity: targetIdentity)
            let explicitlyAllowed = fileScanner?.cache.consumeOneTimeAllowance(
                path: targetPath,
                identity: targetIdentity
            ) ?? false
            let shouldBlock = !explicitlyAllowed && (fileScanner?.allowsEnforcement(of: cached) ?? false)

            // First launch of an unknown, non-identity-signed binary: hash it
            // against the curated database before answering, within a bounded
            // share of the ES deadline, so a known sample is blocked on its
            // first run instead of only on the second. Fails open on timeout.
            let hasCurrentScan = cached.map { fileScanner?.cache.isCurrent($0) == true } ?? false
            let hashBeforeLaunch = !hasCurrentScan
                && !explicitlyAllowed
                && !trustedSigner
                && targetIdentity.size <= Self.preLaunchHashLimit
                && fileScanner?.hasSignatures == true

            // Observation work runs after the AUTH response with value types only.
            let targetIsPlatformBinary = target.is_platform_binary
            let executableInstance = ProcessInstanceIdentity(
                pid: audit_token_to_pid(target.audit_token),
                startSeconds: msg.version >= 3 ? UInt64(target.start_time.tv_sec) : 0,
                startMicroseconds: msg.version >= 3 ? UInt64(target.start_time.tv_usec) : 0,
                pidVersion: Int32(audit_token_to_pidversion(target.audit_token))
            )
            let targetCodeIdentity = ProcessTree.ProcessCodeIdentity(teamID: targetTeamID, signingID: targetSigningID,
                codesigningFlags: target.codesigning_flags, isPlatformBinary: target.is_platform_binary)
            var targetHash = target.cdhash
            let targetCodeHash = withUnsafeBytes(of: &targetHash) { Data($0) }
            if targetIsPlatformBinary, targetCodeIdentity.isValidIdentitySignature,
               targetSigningID == "com.apple.ssh-add" || targetSigningID == "com.apple.ssh-keygen" {
                var audit = target.audit_token
                SecCodeResponsibleProcessIdentityResolver.shared.rememberSSH(pid: executableInstance.pid,
                    audit: withUnsafeBytes(of: &audit) { Data($0) }, hash: targetCodeHash, arguments: execArguments)
            }
            let observe: (Bool, ScanCache.Entry?) -> Void = { [weak self] blocked, verdict in
                self?.dispatchQueue.async { [weak self] in
                    self?.observeExec(
                        targetPath: targetPath,
                        processPath: processPath,
                        pid: pid,
                        parentPid: parentPid,
                        trustedSigner: trustedSigner,
                        targetIsPlatformBinary: targetIsPlatformBinary,
                        targetCodeIdentity: targetCodeIdentity, targetCodeHash: targetCodeHash,
                        scanFirst: verdict == nil,
                        blocked: blocked,
                        verdict: verdict,
                        teamID: targetTeamID,
                        signingID: targetSigningID,
                        arguments: execArguments,
                        responsiblePID: responsiblePID > 0 ? responsiblePID : nil,
                        processIdentity: processIdentity,
                        executableInstance: executableInstance
                    )
                }
            }

            if hashBeforeLaunch, let scanner = fileScanner {
                respondAfterPreLaunchHash(
                    message: message,
                    path: targetPath,
                    identity: targetIdentity,
                    scanner: scanner,
                    completion: observe
                )
            } else {
                let responseAccepted = respond(to: message, allow: !shouldBlock) == true
                observe(shouldBlock && responseAccepted, cached)
            }

        // MARK: AUTH_OPEN — block opening of cached-threat files

        case ES_EVENT_TYPE_AUTH_OPEN:
            let filePath = esString(msg.event.open.file.pointee.path)
            let isRegularFile = msg.event.open.file.pointee.stat.st_mode & S_IFMT == S_IFREG
            let isReadOpen = msg.event.open.fflag & FREAD != 0
            let isWriteOpen = msg.event.open.fflag & (FWRITE | O_TRUNC | O_APPEND) != 0
            let isProtectedWrite = isWriteOpen && tamperProtection?.protects(path: filePath) == true
            if isProtectedWrite {
                var writeBlocked = tamperProtection?.shouldBlockWrite(
                   targetPath: filePath,
                   identity: tamperActorIdentity,
                   nickIdentityValidated: validatedNickTamperActor(
                       auditToken: process.audit_token,
                       identity: tamperActorIdentity
                   )
                ) ?? false
                let leaseAllowed = leasedUpdateAuthorization(
                    targetPath: filePath,
                    operation: .write,
                    process: process,
                    processPath: processPath,
                    identity: tamperActorIdentity
                )
                writeBlocked = writeBlocked && !leaseAllowed
                dispatchQueue.async { [weak self] in
                    self?.tamperProtection?.handleWriteEvent(
                    targetPath: filePath,
                    actorPath: processPath,
                    actorPid: pid,
                    identity: tamperActorIdentity,
                    blocked: writeBlocked,
                    operation: .openWrite
                    )
                }
                if writeBlocked {
                    respond(to: message, allow: false)
                    break
                }
            }
            let fileIdentity = FileIdentity(stat: msg.event.open.file.pointee.stat)
            let cached   = fileScanner?.cache.lookup(
                path: filePath,
                identity: fileIdentity
            )
            let actorUID = audit_token_to_euid(process.audit_token)
            let fileUID = msg.event.open.file.pointee.stat.st_uid
            let credentialStore = isRegularFile && isReadOpen
                ? CredentialAccessPolicy.sensitiveStore(at: filePath) : nil
            // Certificate validation must never stall the ES callback. Resolve
            // identity-bearing third-party readers on the bounded worker path,
            // keyed by the exact kernel cdhash, before deciding own-store access.
            var credentialActorHash = Data()
            var validationAtOpen: Bool?
            let credentialActor = CredentialAccessPolicy.prepareIdentityForOpen(store: credentialStore) {
                var actorCDHash = process.cdhash
                credentialActorHash = withUnsafeBytes(of: &actorCDHash) { Data($0) }
                validationAtOpen = DeveloperIDTrustValidator.shared.cachedValidation(cdhash: credentialActorHash)
                let credentialActorValidated = actorHasTrustedSigner(process) || validationAtOpen == true
                return CredentialAccessPolicy.ValidatedIdentity(
                    bundleID: esOptionalString(process.signing_id),
                    teamID: esOptionalString(process.team_id),
                    signingValidated: credentialActorValidated,
                    isApplePlatform: process.is_platform_binary
                )
            }
            if credentialStore != nil, tamperActorIdentity.isValidIdentitySignature,
               !actorHasTrustedSigner(process),
               deferredResponse == nil, (validationAtOpen == nil
                || DeveloperIDTrustValidator.shared.needsOwningAppPreparation(cdhash: credentialActorHash)),
               !DeveloperIDTrustValidator.shared.refreshRejectedImage(hash: credentialActorHash,
                   path: processPath, team: tamperActorIdentity.teamID, queue: preLaunchQueue) {
                deferCredentialAuthorization(message: message, actorPath: processPath)
                break
            }
            // Deferred opens return through this point exactly once.
            let explicitlyAllowed = fileScanner?.cache.consumeOneTimeAllowance(
                path: filePath, identity: fileIdentity
            ) ?? false
            let ownsCredentialStore = credentialStore != nil && (
                CredentialAccessPolicy.ownsStore(path: filePath, identity: credentialActor)
                || (validationAtOpen == true && CredentialAccessPolicy.ownsStore(path: filePath,
                    identity: DeveloperIDTrustValidator.shared.cachedOwningApp(cdhash: credentialActorHash))))
            let nickBrowserScan = CredentialAccessPolicy.isNickBrowserScan(
                identity: credentialActor, store: credentialStore, readOnly: isReadOpen && !isWriteOpen)
            let strictCredentialRule = "credential_store_access"
            let blockLoginRead = credentialStore == .keychain
                && CredentialAccessPolicy.denyLoginKeychainRead(
                    path: filePath, actorUID: actorUID, ownerUID: fileUID,
                    writeCapable: isWriteOpen,
                    trustedReader: actorHasTrustedSigner(process) || validationAtOpen == true || ownsCredentialStore,
                    explicitlyAllowed: explicitlyAllowed,
                    ruleEnabled: fileScanner?.allowsLoginKeychainProtection(codeFlags: process.codesigning_flags) == true
                )
            let blockCredential = blockLoginRead || (credentialStore != nil
                && !explicitlyAllowed && actorUID != 0 && actorUID == fileUID
                && !actorHasTrustedSigner(process) && !ownsCredentialStore && !nickBrowserScan
                && (credentialStore == .browserCookies || credentialStore == .browserLogins
                    || credentialStore == .sshPrivateKey)
                && fileScanner?.allowsCredentialReadProtection == true)
            let shouldBlock = blockCredential
                || (!explicitlyAllowed && (fileScanner?.allowsEnforcement(of: cached) ?? false))
            let approvedStorageMetadataRead = isReadOpen && !isWriteOpen && !shouldBlock
                && xpcServer?.storageOperationRegistry.permits(
                    pid: pid,
                    pidVersion: processIdentity.pidVersion,
                    event: .metadataRead(path: filePath), kernelResolvedPaths: true
                ) == true

            let responseAccepted = respond(to: message, allow: !shouldBlock) == true

            if isWriteOpen {
                let isExactProfile = fileIntegrityMonitor?.isExactShellProfileKernelPath(filePath) == true
                if isExactProfile {
                    Self.logger.info("Shell profile AUTH_OPEN received path=\(filePath, privacy: .public)")
                    dispatchQueue.async { [weak self] in
                        Self.logger.info(
                            "Shell profile recordShellProfileEvent scheduled path=\(filePath, privacy: .public)"
                        )
                        self?.reportIntegrityViolation(
                            at: filePath, eventDrivenShellProfile: true,
                            actorPID: pid, responsiblePID: responsiblePid,
                            actorPath: processPath
                        )
                    }
                }
            }

            if CredentialAccessPolicy.shouldEvaluateOpen(
                isRead: isReadOpen,
                isRegularFile: isRegularFile,
                isBlocked: shouldBlock,
                isApprovedStorageMetadataRead: approvedStorageMetadataRead || nickBrowserScan
            ),
               let credentialStore {
                rememberAttributionImage(process)
                var actorToken = process.audit_token
                var responsibleToken = process.responsible_audit_token
                var parentToken = process.parent_audit_token
                let observationKey = CredentialObservationGate.Key(
                    actorAudit: withUnsafeBytes(of: &actorToken) { Data($0) }, actorHash: credentialActorHash, actorPath: processPath,
                    signingID: tamperActorIdentity.signingID, teamID: tamperActorIdentity.teamID,
                    codeFlags: process.codesigning_flags,
                    responsibleAudit: withUnsafeBytes(of: &responsibleToken) { Data($0) },
                    parentAudit: withUnsafeBytes(of: &parentToken) { Data($0) },
                    path: filePath, file: fileIdentity, owner: fileUID, store: credentialStore.rawValue)
                // Correlation is independent of optional attribution admission.
                // Preserve the latest exact source even for a coalesced read.
                if credentialStore == .keychain {
                    let chain = credentialObservationGate.chainKey(for: observationKey)
                    let correlated = chain.map { key in
                        credentialReportLock.withLock {
                            recentKeychainCommands[key]?.matchesFollowUp(chainKey: key,
                                processPID: processIdentity.pid, processPIDVersion: processIdentity.pidVersion,
                                at: Date()) ?? false
                        }
                    } ?? false
                    if !correlated { keychainTransferFallback.recordRead(sourcePath: filePath, process: processIdentity, at: Date()) }
                }
                let ticket: CredentialObservationGate.Ticket
                switch credentialObservationGate.admit(observationKey) {
                case .coalesced: break
                case .pressure(let report):
                    if report {
                        dispatchQueue.async { [weak self] in
                            self?.reportThreat(ESEvent(eventType: .authOpen, processPath: processPath,
                                pid: pid, parentPid: parentPid, decision: .notApplicable,
                                threat: .init(threatName: "Credential observation degraded under load", threatFamily: "protection-continuity",
                                    metadata: ["rule": "credential_observation_pressure", "ruleTier": "review",
                                               "deliveryLevel": "inform", "analysisDropped": "true", "enforcementUnchanged": "true"])))
                        }
                    }
                case .admitted(let admittedTicket):
                    ticket = admittedTicket
                    let sshArguments = credentialStore == .sshPrivateKey
                        ? SecCodeResponsibleProcessIdentityResolver.shared.sshArguments(pid: pid,
                            audit: observationKey.actorAudit, hash: observationKey.actorHash) : nil
                    dispatchQueue.async { [weak self] in
                        guard let self else { return }
                        self.credentialObservationGate.began(ticket)
                        defer { self.credentialObservationGate.workEnded() }
                        self.observeCredentialStoreOpen(
                        store: credentialStore,
                        path: filePath,
                        actorPath: processPath,
                        actorPID: pid,
                        parentPID: parentPid,
                        responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                        processIdentity: processIdentity,
                        actorIdentity: tamperActorIdentity,
                        actorUID: actorUID,
                        actorDistributionValidated: credentialActor?.signingValidated == true,
                        sshReadOwner: isWriteOpen ? nil : (actorUID, fileUID),
                        sshArguments: sshArguments, observationTicket: ticket
                    )
                    }
                }
            }
            // Normal file opens are extremely high-volume and add no useful
            // user-facing information. Forward only an actual blocked threat.
            if shouldBlock && responseAccepted {
                let event = ESEvent(
                    eventType:   .authOpen,
                    processPath: processPath,
                    pid:         pid,
                    parentPid:   parentPid,
                    filePath:    filePath,
                    decision:    .deny,
                    threat:      ESEvent.ThreatContext(
                        sha256:       cached?.hash,
                        threatName:   blockLoginRead ? "Blocked direct access to the login Keychain"
                            : (blockCredential ? "Blocked access to a credential store" : cached?.threatName),
                        threatFamily: blockCredential ? "credential-access" : cached?.threatFamily,
                        metadata: blockCredential ? [
                            "reason": strictCredentialRule,
                            "distributionStatus": DeveloperIDTrustValidator.shared.distributionStatus(cdhash: credentialActorHash).map { String($0) } ?? "unavailable",
                            "actorSignatureValid": String(tamperActorIdentity.isValidIdentitySignature),
                            "rule": strictCredentialRule,
                            "ruleTier": "protected",
                            "detectionKind": "credential-access",
                            "credentialStore": credentialStore?.rawValue ?? ""
                        ] : nil
                    )
                )
                if blockCredential {
                    dispatchQueue.async { [weak self] in
                        self?.reportCredentialDenial(event, actorInstance: processIdentity)
                    }
                } else {
                    pushEvent(event, actorInstance: processIdentity)
                }
            }

        // MARK: AUTH_CREATE — heuristic-only (can't hash a file that doesn't exist yet)

        case ES_EVENT_TYPE_AUTH_CREATE:
            let filePath: String
            if msg.event.create.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                filePath = esString(msg.event.create.destination.existing_file.pointee.path)
            } else {
                let dir  = esString(msg.event.create.destination.new_path.dir.pointee.path)
                let name = esString(msg.event.create.destination.new_path.filename)
                filePath = dir + "/" + name
            }

            let createBlocked: Bool
            if tamperProtection?.protects(path: filePath) == true {
                let ordinarilyBlocked = tamperProtection?.shouldBlockWrite(
                    targetPath: filePath,
                    identity: tamperActorIdentity,
                    nickIdentityValidated: validatedNickTamperActor(
                        auditToken: process.audit_token,
                        identity: tamperActorIdentity
                    )
                ) ?? false
                let leaseAllowed = leasedUpdateAuthorization(
                    targetPath: filePath,
                    operation: .write,
                    process: process,
                    processPath: processPath,
                    identity: tamperActorIdentity
                )
                createBlocked = ordinarilyBlocked && !leaseAllowed
            } else {
                createBlocked = false
            }
            if createBlocked {
                respond(to: message, allow: false)
                dispatchQueue.async { [weak self] in
                    self?.tamperProtection?.handleWriteEvent(
                    targetPath: filePath,
                    actorPath: processPath,
                    actorPid: pid,
                    identity: tamperActorIdentity,
                    blocked: true,
                    operation: .create
                    )
                }
                break
            }
            if tamperProtection?.protects(path: filePath) == true {
                dispatchQueue.async { [weak self] in
                    self?.tamperProtection?.handleWriteEvent(
                    targetPath: filePath,
                    actorPath: processPath,
                    actorPid: pid,
                    identity: tamperActorIdentity,
                    blocked: false,
                    operation: .create
                    )
                }
            }

            // This is heuristic-only: there is no file to hash yet. Observe and
            // report suspicious creates, but fail open so AirDrop, Handoff,
            // installers and developer builds cannot be disrupted.
            let processSuspect = fileScanner?.isUntrustedLocation(processPath) ?? false
            let destSuspect    = fileScanner?.isUntrustedLocation(filePath) ?? false
            let isSuspicious   = processSuspect && destSuspect
            respond(to: message, allow: true)
            behaviorTracker?.recordCreate(
                pid: pid,
                processGroupID: processGroupID,
                processPath: processPath,
                path: filePath,
                pidVersion: processIdentity.pidVersion
            )

            if isSuspicious {
                guard !isTrustedPlatformActor(processPath) else { break }
                pushEvent(ESEvent(
                    eventType:    .authOpen,   // reuse open type; CREATE is filtered in UI
                    processPath:  processPath,
                    pid:          pid,
                    parentPid:    parentPid,
                    filePath:     filePath,
                    decision:     .allow
                ))
            }

        // MARK: AUTH_TRUNCATE / AUTH_LINK / AUTH_CLONE — protect Nick bundle contents

        case ES_EVENT_TYPE_AUTH_TRUNCATE:
            handleProtectedWriteAuthorization(
                message: message,
                targetPath: esString(msg.event.truncate.target.pointee.path),
                process: process,
                processPath: processPath,
                pid: pid,
                identity: tamperActorIdentity,
                operation: .truncate
            )

        case ES_EVENT_TYPE_AUTH_LINK:
            handleProtectedWriteAuthorization(
                message: message,
                targetPath: esString(msg.event.link.target_dir.pointee.path)
                    + "/" + esString(msg.event.link.target_filename),
                process: process,
                processPath: processPath,
                pid: pid,
                identity: tamperActorIdentity,
                operation: .link
            )

        case ES_EVENT_TYPE_AUTH_CLONE:
            let cloneSource = esString(msg.event.clone.source.pointee.path)
            if CredentialAccessPolicy.sensitiveStore(at: cloneSource) == .keychain {
                let cloneDestination = esString(msg.event.clone.target_dir.pointee.path)
                    + "/" + esString(msg.event.clone.target_name)
                dispatchQueue.async { [weak self] in
                    self?.reportKeychainTransfer(
                        sourcePath: cloneSource, destinationPath: cloneDestination,
                        actorPath: processPath,
                        actorPID: pid, parentPID: parentPid,
                        responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                        processIdentity: processIdentity,
                        actorIdentity: tamperActorIdentity,
                        operation: "clone"
                    )
                }
            }
            handleProtectedWriteAuthorization(
                message: message,
                targetPath: esString(msg.event.clone.target_dir.pointee.path)
                    + "/" + esString(msg.event.clone.target_name),
                process: process,
                processPath: processPath,
                pid: pid,
                identity: tamperActorIdentity,
                operation: .clone
            )

        // MARK: AUTH_MMAP — block mapping of cached-threat files

        case ES_EVENT_TYPE_AUTH_MMAP:
            let filePath = esString(msg.event.mmap.source.pointee.path)
            let cached   = fileScanner?.cache.lookup(
                path: filePath,
                identity: FileIdentity(stat: msg.event.mmap.source.pointee.stat)
            )
            let shouldBlock = fileScanner?.allowsEnforcement(of: cached) ?? false

            respond(to: message, allow: !shouldBlock)

        // MARK: AUTH_COPYFILE — block copying of cached-threat files

        case ES_EVENT_TYPE_AUTH_COPYFILE:
            let srcPath  = esString(msg.event.copyfile.source.pointee.path)
            let copyDestination = esString(msg.event.copyfile.target_dir.pointee.path)
                + "/" + esString(msg.event.copyfile.target_name)
            if tamperProtection?.protects(path: copyDestination) == true {
                handleProtectedWriteAuthorization(
                    message: message,
                    targetPath: copyDestination,
                    process: process,
                    processPath: processPath,
                    pid: pid,
                    identity: tamperActorIdentity,
                    operation: .copyfile
                )
                break
            }
            let cached   = fileScanner?.cache.lookup(
                path: srcPath,
                identity: FileIdentity(stat: msg.event.copyfile.source.pointee.stat)
            )
            let actorUID = audit_token_to_euid(process.audit_token)
            let blocksKeychainCopy = actorUID != 0
                && actorUID == msg.event.copyfile.source.pointee.stat.st_uid
                && parentPid > 1
                && CredentialAccessPolicy.shouldReportKeychainTransfer(
                    sourcePath: srcPath, destinationPath: copyDestination
                )
                && fileScanner?.allowsStrictRule("keychain_store_transfer") == true
            let shouldBlock = blocksKeychainCopy || (fileScanner?.allowsEnforcement(of: cached) ?? false)

            let responseAccepted = respond(to: message, allow: !shouldBlock) == true
            if blocksKeychainCopy, responseAccepted {
                let event = ESEvent(
                    eventType: .authCopyFile, processPath: processPath, pid: pid,
                    parentPid: parentPid, filePath: srcPath, decision: .deny,
                    threat: .init(threatName: "Blocked a Keychain copy", threatFamily: "credential-access",
                                  metadata: ["rule": "keychain_store_transfer", "ruleTier": "protected",
                                             "detectionKind": "credential-access", "credentialStore": "keychain"])
                )
                dispatchQueue.async { [weak self] in self?.reportThreat(event, actorInstance: processIdentity) }
            } else if !shouldBlock, CredentialAccessPolicy.sensitiveStore(at: srcPath) == .keychain {
                dispatchQueue.async { [weak self] in
                    self?.reportKeychainTransfer(
                        sourcePath: srcPath, destinationPath: copyDestination,
                        actorPath: processPath,
                        actorPID: pid, parentPID: parentPid,
                        responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                        processIdentity: processIdentity,
                        actorIdentity: tamperActorIdentity,
                        operation: "copyfile"
                    )
                }
            }

        case ES_EVENT_TYPE_AUTH_EXCHANGEDATA:
            let firstPath = esString(msg.event.exchangedata.file1.pointee.path)
            let secondPath = esString(msg.event.exchangedata.file2.pointee.path)
            respond(to: message, allow: true)
            for (sourcePath, destinationPath) in [(firstPath, secondPath), (secondPath, firstPath)]
            where CredentialAccessPolicy.sensitiveStore(at: sourcePath) == .keychain {
                dispatchQueue.async { [weak self] in
                    self?.reportKeychainTransfer(
                        sourcePath: sourcePath, destinationPath: destinationPath,
                        actorPath: processPath,
                        actorPID: pid, parentPID: parentPid,
                        responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                        processIdentity: processIdentity,
                        actorIdentity: tamperActorIdentity,
                        operation: "exchangedata"
                    )
                }
            }

        case ES_EVENT_TYPE_NOTIFY_WRITE:
            let filePath = esString(msg.event.write.target.pointee.path)
            let isExactProfile = fileIntegrityMonitor?.isExactShellProfileKernelPath(filePath) == true
            guard isExactProfile else { break }
            Self.logger.info("Shell profile ES NOTIFY_WRITE received path=\(filePath, privacy: .public)")
            dispatchQueue.async { [weak self] in
                self?.reportIntegrityViolation(
                    at: filePath, eventDrivenShellProfile: true,
                    actorPID: pid, responsiblePID: responsiblePid, actorPath: processPath
                )
            }

        // MARK: NOTIFY_CLOSE (modified) — scan modified files, run FIM, trigger remediation

        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            guard msg.event.close.modified else { break }
            let filePath = esString(msg.event.close.target.pointee.path)
            // The content changed: any cached verdict describes the old bytes.
            fileScanner?.cache.invalidate(path: filePath)
            let actorIsPlatformBinary = process.is_platform_binary
            let actorHasTrustedSigner = self.actorHasTrustedSigner(process)

            dispatchQueue.async { [weak self] in
                guard let self else { return }

                self.verifyPotentialKeychainTransferOnClose(
                    destinationPath: filePath,
                    actorPath: processPath,
                    actorPID: pid,
                    parentPID: parentPid,
                    responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                    processIdentity: processIdentity,
                    actorIdentity: tamperActorIdentity
                )

                // One event per completed modification replaces the former
                // per-write XPC stream, which could deliver thousands of main
                // actor updates for database journals and logs.
                self.behaviorTracker?.record(
                    pid: pid, processPath: processPath,
                    eventType: .fileWrite, detail: filePath
                )
                let isTrustedBuildOutput = self.isTrustedDeveloperBuild(
                    actorPath: processPath,
                    actorIsPlatformBinary: actorIsPlatformBinary,
                    filePath: filePath
                )

                // --- Phase 6: Email attachment detection ---
                let emailEvent = self.emailAttachmentMonitor?.evaluate(filePath: filePath)
                // --- File Integrity Monitoring ---
                if self.fileIntegrityMonitor?.shouldCheck(filePath) == true {
                    self.reportIntegrityViolation(
                        at: filePath,
                        eventDrivenShellProfile: self.fileIntegrityMonitor?.isExactShellProfileKernelPath(filePath) == true,
                        actorPID: pid, responsiblePID: responsiblePid,
                        actorPath: processPath
                    )
                }

                // Ransomware heuristics run once at close and read at most a
                // small prefix. Canary names and known extensions do not need
                // the file contents; entropy is only a supporting signal.
                let ransomwareSample: Data?
                if !isTrustedBuildOutput,
                   self.ransomwareDetector?.needsContentSample(filePath: filePath) == true {
                    ransomwareSample = self.boundedFileSample(
                        at: filePath,
                        maximumBytes: 1_048_576
                    )
                } else {
                    ransomwareSample = nil
                }
                if !isTrustedBuildOutput,
                   let alert = self.ransomwareDetector?.evaluate(
                    pid: pid,
                    processPath: processPath,
                    filePath: filePath,
                    fileData: ransomwareSample,
                    actorIsPlatformBinary: actorIsPlatformBinary,
                    actorHasTrustedSigner: actorHasTrustedSigner
                ) {
                    self.reportRansomware(
                        alert,
                        pid: pid,
                        parentPid: parentPid,
                        processPath: processPath,
                        filePath: filePath,
                        processIdentity: processIdentity,
                        actorAuditToken: actorAuditToken,
                        responsiblePID: responsiblePid
                    )
                }

                // --- Threat Detection + Remediation ---
                let completedIdentity = FileIdentity(path: filePath)
                let ordinaryDeepScan = self.shouldDeepScanModifiedFile(at: filePath, size: completedIdentity?.size)
                let size = completedIdentity?.size ?? 0
                let mailCandidate = emailEvent?.isScanCandidate == true
                if mailCandidate, size > EmailAttachmentPolicy.liveSizeLimit {
                    self.emailAttachmentMonitor?.recordOversizedAttachment()
                }
                let shouldDeepScan = ordinaryDeepScan
                    || (mailCandidate && size > 0 && size <= EmailAttachmentPolicy.liveSizeLimit)
                let exactSignatureDecision = completedIdentity.map {
                    ScanCandidatePolicy.completedWriteExactSignatureDecision(
                        path: filePath,
                        fileSize: $0.size
                    )
                } ?? .skip(.empty)
                if exactSignatureDecision == .skip(.overSizeLimit) {
                    Self.logger.info(
                        "Completed-write exact-signature check skipped over size cap: \(filePath, privacy: .private)"
                    )
                }
                let shouldCheckExactSignature = exactSignatureDecision == .check
                guard shouldDeepScan || shouldCheckExactSignature else { return }
                // Xcode/SwiftPM build products are rewritten constantly and
                // legitimately contain linker/install/persistence strings that
                // generic YARA rules match. Apple developer tools remain covered
                // by exact hash intelligence, but heuristic scanning here only
                // creates noise and previously broke builds.
                if isTrustedBuildOutput {
                    return
                }
                guard let scanner = self.fileScanner else { return }
                let result: FileScanner.ScanResult
                if shouldDeepScan {
                    self.pushEvent(ESEvent(
                        eventType: .notifyWrite,
                        processPath: processPath,
                        pid: pid,
                        parentPid: parentPid,
                        filePath: filePath,
                        decision: .notApplicable
                    ))
                    result = scanner.scan(filePath: filePath, maximumBytes: EmailAttachmentPolicy.liveSizeLimit)
                } else {
                    guard let completedIdentity,
                          let signatureResult = scanner.exactSignatureMatch(
                            path: filePath,
                            identity: completedIdentity
                          ) else { return }
                    result = signatureResult
                }
                if let source = emailEvent?.source,
                   let review = result.attachmentReviewEvent(source: source, actorPath: processPath,
                                                           pid: pid, parentPID: parentPid) {
                    self.reportThreat(review, actorInstance: processIdentity)
                    return
                }
                guard result.isThreat else { return }
                self.reportDetectedThreat(
                    result,
                    processPath: processPath,
                    pid: pid,
                    parentPid: parentPid,
                    filePath: filePath,
                    processIdentity: processIdentity,
                    actorAuditToken: actorAuditToken,
                    terminateProcess: emailEvent == nil,
                    allowAutomaticResponse: ordinaryDeepScan || shouldCheckExactSignature
                )
            }

        // MARK: NOTIFY_RENAME — invalidate cache; track rename for ransomware detection

        // MARK: AUTH_RENAME — block tampering with Nick's own files; track renames

        case ES_EVENT_TYPE_AUTH_RENAME:
            let srcPath = esString(msg.event.rename.source.pointee.path)
            let destinationPath: String
            if msg.event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                destinationPath = esString(msg.event.rename.destination.existing_file.pointee.path)
            } else {
                let directory = esString(msg.event.rename.destination.new_path.dir.pointee.path)
                destinationPath = directory + "/" + esString(msg.event.rename.destination.new_path.filename)
            }
            if xpcServer?.storageOperationRegistry.permits(
                pid: pid,
                pidVersion: processIdentity.pidVersion,
                event: .trashRename(source: srcPath, destination: destinationPath), kernelResolvedPaths: true
            ) == true {
                respond(to: message, allow: true)
                fileScanner?.cache.invalidate(path: srcPath)
                break
            }
            let protectsRename = tamperProtection?.protects(path: srcPath) == true
                || tamperProtection?.protects(path: destinationPath) == true
            let consoleUser = protectsRename
                ? callbackSafeConsoleUser(destinationPath: destinationPath, process: process)
                : nil
            let renameBlocked: Bool
            if protectsRename {
                let ordinarilyBlocked = tamperProtection?.shouldBlockRename(
                    sourcePath: srcPath,
                    destinationPath: destinationPath,
                    identity: tamperActorIdentity,
                    nickIdentityValidated: validatedNickTamperActor(
                        auditToken: process.audit_token,
                        identity: tamperActorIdentity
                    ),
                    consoleUser: consoleUser
                ) ?? false
                let leaseAllowed = leasedUpdateAuthorization(
                    targetPath: destinationPath,
                    sourcePath: srcPath,
                    operation: .rename,
                    process: process,
                    processPath: processPath,
                    identity: tamperActorIdentity
                )
                renameBlocked = ordinarilyBlocked && !leaseAllowed
            } else {
                renameBlocked = false
            }
            let actorUID = audit_token_to_euid(process.audit_token)
            let extensionAdded = RansomwareRenamePolicy.introducedExtension(
                source: srcPath, destination: destinationPath
            )
            let blocksRansomwareRename: Bool
            if !protectsRename, actorUID != 0,
               actorUID == msg.event.rename.source.pointee.stat.st_uid,
               destinationPath.hasPrefix("/Users/"),
               (srcPath as NSString).deletingLastPathComponent
                   == (destinationPath as NSString).deletingLastPathComponent,
               let extensionAdded, ["locked", "lockbit", "locky", "wncry"].contains(extensionAdded),
               fileScanner?.allowsStrictRule("mass_file_rename") == true,
               let burst = behaviorTracker?.extensionChangeBurst(
                   pid: pid, burstScope: renameBurstScope(for: destinationPath)
               ),
               burst.newExtension == extensionAdded,
               burst.fileCount >= RansomwareDetector.extensionBurstThreshold {
                blocksRansomwareRename = true
            } else {
                blocksRansomwareRename = false
            }
            let responseAccepted = esClient?.respond(
                to: message, allow: !renameBlocked && !blocksRansomwareRename
            ) == true
            if blocksRansomwareRename, responseAccepted {
                let event = ESEvent(
                    eventType: .authRename, processPath: processPath, pid: pid,
                    parentPid: parentPid, filePath: destinationPath, decision: .deny,
                    threat: .init(threatName: "Blocked a ransomware-style rename", threatFamily: "ransomware",
                                  metadata: ["rule": "mass_file_rename", "ruleTier": "protected",
                                             "detectionKind": "ransomware-behavior"])
                )
                dispatchQueue.async { [weak self] in self?.reportThreat(event, actorInstance: processIdentity) }
            }
            if !renameBlocked, !blocksRansomwareRename,
               CredentialAccessPolicy.sensitiveStore(at: srcPath) == .keychain {
                dispatchQueue.async { [weak self] in
                    self?.reportKeychainTransfer(
                        sourcePath: srcPath, destinationPath: destinationPath,
                        actorPath: processPath,
                        actorPID: pid, parentPID: parentPid,
                        responsiblePID: responsiblePid > 0 ? responsiblePid : nil,
                        processIdentity: processIdentity,
                        actorIdentity: tamperActorIdentity,
                        operation: "rename"
                    )
                }
            }
            if !renameBlocked && !blocksRansomwareRename {
                dispatchQueue.async { [weak self] in
                    guard let self,
                          self.behaviorTracker?.wasRecentlyCreated(
                            path: srcPath, by: pid, processGroupID: processGroupID
                          ) == true,
                          FileManager.default.fileExists(atPath: destinationPath)
                    else { return }
                    let evidence = BehaviorTracker.RenameReplacementEvidence(
                        sourceData: self.boundedFileSample(at: srcPath, maximumBytes: 65_536),
                        destinationData: self.boundedFileSample(at: destinationPath, maximumBytes: 65_536),
                        destinationExisted: true
                    )
                    self.behaviorTracker?.recordRenameIntent(
                        pid: pid, source: srcPath, destination: destinationPath,
                        evidence: evidence
                    )
                }
            }
            dispatchQueue.async { [weak self] in
                self?.tamperProtection?.handleRenameEvent(
                srcPath: srcPath,
                destinationPath: destinationPath,
                actorPath: processPath,
                actorPid: pid,
                identity: tamperActorIdentity,
                blocked: renameBlocked,
                consoleUser: consoleUser
                )
            }
            // Behaviour is recorded from NOTIFY_RENAME, which reflects only
            // renames that actually happened (recording both double-counted).
            fileScanner?.cache.invalidate(path: srcPath)

        // MARK: NOTIFY_RENAME — cache invalidation, behaviour, ransomware

        case ES_EVENT_TYPE_NOTIFY_RENAME:
            let notifySrcPath = esString(msg.event.rename.source.pointee.path)
            fileScanner?.cache.invalidate(path: notifySrcPath)
            let notifyDestPath: String
            let destinationSupportsRegularRename: Bool
            if msg.event.rename.destination_type == ES_DESTINATION_TYPE_EXISTING_FILE {
                let destination = msg.event.rename.destination.existing_file.pointee
                notifyDestPath = esString(destination.path)
                destinationSupportsRegularRename = destination.stat.st_mode & S_IFMT == S_IFREG
            } else {
                let dir  = esString(msg.event.rename.destination.new_path.dir.pointee.path)
                let name = esString(msg.event.rename.destination.new_path.filename)
                notifyDestPath = dir + "/" + name
                destinationSupportsRegularRename = true
            }
            let isRegularFileRename = destinationSupportsRegularRename
                && msg.event.rename.source.pointee.stat.st_mode & S_IFMT == S_IFREG
            if xpcServer?.storageOperationRegistry.permits(
                pid: pid,
                pidVersion: processIdentity.pidVersion,
                event: .trashRename(source: notifySrcPath, destination: notifyDestPath), kernelResolvedPaths: true
            ) == true {
                fileScanner?.cache.invalidate(path: notifySrcPath)
                fileScanner?.cache.invalidate(path: notifyDestPath)
                break
            }
            fileScanner?.cache.invalidate(path: notifyDestPath)
            var parentAudit = process.parent_audit_token
            let updaterAudit = process.is_platform_binary && tamperActorIdentity.signingID == "com.apple.ditto"
                ? withUnsafeBytes(of: &parentAudit) { Data($0) } : nil
            var renameHash = process.cdhash
            let pythonHash = tamperActorIdentity.signingID == "com.apple.python3" ? withUnsafeBytes(of: &renameHash) { Data($0) } : nil
            let renameIsCreation = msg.event.rename.destination_type == ES_DESTINATION_TYPE_NEW_PATH
            let renameActorIsPlatform = process.is_platform_binary && tamperActorIdentity.isValidIdentitySignature
            let renameActorTrusted = actorHasTrustedSigner(process)
            let renameTeamID = esOptionalString(process.team_id)
            let renameSigningID = esOptionalString(process.signing_id)
            let renameBurstScope = renameBurstScope(for: notifyDestPath)
            // A short-lived clang process may exit before dispatchQueue handles
            // its rename. Match the exact paths and snapshot creation evidence
            // before NOTIFY_EXIT can remove it. Other renames keep their usual path.
            let hasClangDependencyCreationEvidence = isRegularFileRename
                && RansomwareRenamePolicy.isClangDependencyFinalization(
                    isValidPlatformBinary: renameActorIsPlatform && tamperActorIdentity.isValidIdentitySignature,
                    signingID: renameSigningID, teamID: renameTeamID, processPath: processPath,
                    source: notifySrcPath, destination: notifyDestPath
                )
                && behaviorTracker?.hasRecentCreationByProcessInstance(
                    path: notifySrcPath, pid: pid, pidVersion: processIdentity.pidVersion, at: Date()
                ) == true
            dispatchQueue.async { [weak self] in
                guard let self else { return }
                for path in [notifySrcPath, notifyDestPath]
                where self.fileIntegrityMonitor?.shouldCheck(path) == true {
                    self.reportIntegrityViolation(
                        at: path,
                        eventDrivenShellProfile: self.fileIntegrityMonitor?.isExactShellProfileKernelPath(path) == true,
                        actorPID: pid, responsiblePID: responsiblePid,
                        actorPath: processPath
                    )
                }
                guard !AppleSyncRenamePolicy.isRoutineMaintenanceRename(
                    isPlatformBinary: renameActorIsPlatform,
                    signingID: renameSigningID,
                    source: notifySrcPath,
                    destination: notifyDestPath
                ) else { return }
                var routineFinalization = renameIsCreation && isRegularFileRename &&
                    AppleSyncRenamePolicy.isCacheFinalization(platform: renameActorIsPlatform,
                        signer: renameSigningID, source: notifySrcPath, destination: notifyDestPath)
                if AppleSyncRenamePolicy.isSDKStubFinalization(
                    platform: renameActorIsPlatform, signer: renameSigningID,
                    creation: renameIsCreation, regular: isRegularFileRename,
                    source: notifySrcPath, destination: notifyDestPath
                ) { routineFinalization = true }
                if renameIsCreation, isRegularFileRename, let pythonHash,
                   tamperActorIdentity.isValidIdentitySignature,
                   ScopedUpdaterRenamePolicy.pythonBytecode(source: notifySrcPath, destination: notifyDestPath),
                   DeveloperIDTrustValidator.shared.isAppleImage(path: processPath, expectedHash: pythonHash) {
                    routineFinalization = true
                }
                if renameActorIsPlatform, renameSigningID == "com.apple.ditto",
                   let appRange = notifyDestPath.range(of: "/WhatsApp.app/Contents/") {
                    let stagedApp = String(notifyDestPath[..<appRange.lowerBound]) + "/WhatsApp.app"
                    let decision = ScopedUpdaterRenamePolicy.whatsAppStagedResourceDecision(
                        actorIsAppleDitto: true,
                        validatedBundleTeam: DeveloperIDTrustValidator.shared.validatedDistributionTeam(path: stagedApp),
                        source: notifySrcPath, destination: notifyDestPath
                    )
                    self.updaterRenameDiagnostics.record(decision)
                    if decision == .matched { routineFinalization = true }
                    if decision == .validationUnavailable, renameIsCreation, isRegularFileRename,
                       let updaterAudit,
                       let parent = SecCodeResponsibleProcessIdentityResolver.shared.capturedImage(pid: parentPid, audit: updaterAudit),
                       parent.signingID == "Autoupdate", let team = parent.teamID, !parent.hash.isEmpty,
                       ScopedUpdaterRenamePolicy.isStagedUpdaterParent(path: parent.path, team: team, validated: true),
                       DeveloperIDTrustValidator.shared.validatesUpdater(path: parent.path, hash: parent.hash, team: team) {
                        routineFinalization = true
                    }
                }
                if renameActorIsPlatform, renameSigningID == "com.apple.ditto",
                   notifyDestPath.hasPrefix("/Applications/WhatsApp.app/Contents/"),
                   let updater = SecCodeResponsibleProcessIdentityResolver.shared.identity(pid: parentPid, pathHint: nil),
                   ScopedUpdaterRenamePolicy.matchesWhatsAppResourceRename(
                    actorIsAppleDitto: true,
                    updaterValidated: DeveloperIDTrustValidator.shared.isValidatedDistribution(path: updater.path),
                    updaterPath: self.processTree?.attackChain(pid: parentPid).last?.path ?? "", updaterTeamID: updater.teamID,
                    source: notifySrcPath, destination: notifyDestPath
                   ) { return }
                if ScopedUpdaterRenamePolicy.matchesCodexSessionCompression(
                    developerIDValidated: true, teamID: renameTeamID, signingID: renameSigningID,
                    source: notifySrcPath, destination: notifyDestPath
                ), DeveloperIDTrustValidator.shared.isValidated(path: processPath) { routineFinalization = true }
                if ScopedUpdaterRenamePolicy.matchesOpenAISparkleRename(
                    processPath: processPath, signingID: renameSigningID, teamID: renameTeamID,
                    source: notifySrcPath, destination: notifyDestPath
                ), DeveloperIDTrustValidator.shared.isValidated(path: processPath) {
                    return
                }
                self.behaviorTracker?.recordRename(
                    pid: pid, processGroupID: processGroupID, processPath: processPath,
                    source: notifySrcPath, destination: notifyDestPath,
                    burstScope: renameBurstScope,
                    replacementEvidence: self.behaviorTracker?.consumeRenameIntent(
                        pid: pid, source: notifySrcPath, destination: notifyDestPath
                    ),
                    hasClangDependencyCreationEvidence: hasClangDependencyCreationEvidence,
                    routineFinalization: routineFinalization
                )
                self.processTree?.recordFileAccess(pid: pid, path: notifySrcPath, operation: "rename")
                let browserIdentityCandidate = BrowserDownloadRenamePolicy.shouldIgnoreDestination(
                    destination: notifyDestPath,
                    developerIDValidated: true,
                    teamID: renameTeamID,
                    signingID: renameSigningID
                )
                let validatedBrowserDownload = browserIdentityCandidate
                    && DeveloperIDTrustValidator.shared.isValidated(path: processPath)
                if let alert = self.ransomwareDetector?.evaluateRename(
                    pid: pid,
                    processPath: processPath,
                    source: notifySrcPath,
                    destination: notifyDestPath,
                    burstScope: renameBurstScope,
                    actorIsPlatformBinary: renameActorIsPlatform,
                    actorHasTrustedSigner: renameActorTrusted,
                    ignoreBrowserDownloadDestination: validatedBrowserDownload
                ) {
                    self.reportRansomware(
                        alert,
                        pid: pid,
                        parentPid: parentPid,
                        processPath: processPath,
                        filePath: notifyDestPath,
                        processIdentity: processIdentity,
                        actorAuditToken: actorAuditToken,
                        responsiblePID: responsiblePid,
                        actorIsPlatformBinary: renameActorIsPlatform,
                        teamID: renameTeamID,
                        signingID: renameSigningID,
                        burstKey: "\(renameBurstScope.lineage)|\(renameBurstScope.destinationDirectory)",
                        renameSourcePath: notifySrcPath
                    )
                }

                // Browsers and Finder commonly finish a download by renaming a
                // temporary file. Check the final intake path by exact hash so
                // `.txt` and extensionless known samples cannot evade the
                // completed-write scan. Temporary suffixes are excluded by the
                // shared policy to avoid duplicate pre-finalization findings.
                if let scanner = self.fileScanner,
                   let destinationIdentity = FileIdentity(path: notifyDestPath) {
                    let signatureDecision = ScanCandidatePolicy.completedWriteExactSignatureDecision(
                        path: notifyDestPath,
                        fileSize: destinationIdentity.size
                    )
                    if signatureDecision == .skip(.overSizeLimit) {
                        Self.logger.info(
                            "Completed-write exact-signature check skipped over size cap after rename: \(notifyDestPath, privacy: .private)"
                        )
                    }
                    guard signatureDecision == .check,
                          let result = scanner.exactSignatureMatch(
                            path: notifyDestPath,
                            identity: destinationIdentity
                          ) else { return }
                    self.reportDetectedThreat(
                        result,
                        processPath: processPath,
                        pid: pid,
                        parentPid: parentPid,
                        filePath: notifyDestPath,
                        processIdentity: processIdentity,
                        actorAuditToken: actorAuditToken,
                        terminateProcess: true
                    )
                }
            }

        // MARK: AUTH_UNLINK — block deletion of Nick's protected files

        case ES_EVENT_TYPE_AUTH_UNLINK:
            let unlinkTarget = esString(msg.event.unlink.target.pointee.path)
            let unlinkBlocked: Bool
            if tamperProtection?.protects(path: unlinkTarget) == true {
                let ordinarilyBlocked = tamperProtection?.shouldBlockUnlink(
                    targetPath: unlinkTarget,
                    identity: tamperActorIdentity,
                    nickIdentityValidated: validatedNickTamperActor(
                        auditToken: process.audit_token,
                        identity: tamperActorIdentity
                    )
                ) ?? false
                let leaseAllowed = leasedUpdateAuthorization(
                    targetPath: unlinkTarget,
                    operation: .unlink,
                    process: process,
                    processPath: processPath,
                    identity: tamperActorIdentity
                )
                unlinkBlocked = ordinarilyBlocked && !leaseAllowed
            } else {
                unlinkBlocked = false
            }
            respond(to: message, allow: !unlinkBlocked)
            dispatchQueue.async { [weak self] in
                self?.tamperProtection?.handleUnlinkEvent(
                    targetPath: unlinkTarget,
                    actorPath: processPath,
                    actorPid: pid,
                    identity: tamperActorIdentity,
                    blocked: unlinkBlocked
                )
            }
            if !unlinkBlocked {
                fileScanner?.cache.invalidate(path: unlinkTarget)
            }

        // MARK: NOTIFY_UNLINK — invalidate cache for deleted files

        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            let filePath = esString(msg.event.unlink.target.pointee.path)
            fileScanner?.cache.invalidate(path: filePath)
            dispatchQueue.async { [weak self] in
                self?.reportIntegrityViolation(
                    at: filePath, actorPID: pid, responsiblePID: responsiblePid,
                    actorPath: processPath
                )
            }
            // Encrypt-to-new-file ransomware deletes the originals, including
            // a canary it never modified in place.
            if ransomwareDetector?.canaryManager.isCanary(path: filePath) == true,
               !process.is_platform_binary {
                let unlinkActorTrusted = actorHasTrustedSigner(process)
                dispatchQueue.async { [weak self] in
                    guard let self,
                          let alert = self.ransomwareDetector?.evaluate(
                            pid: pid,
                            processPath: processPath,
                            filePath: filePath,
                            fileData: nil,
                            actorHasTrustedSigner: unlinkActorTrusted
                          ) else { return }
                    self.reportRansomware(
                        alert,
                        pid: pid,
                        parentPid: parentPid,
                        processPath: processPath,
                        filePath: filePath,
                        processIdentity: processIdentity,
                        actorAuditToken: actorAuditToken,
                        responsiblePID: responsiblePid
                    )
                }
            }

        // MARK: NOTIFY_FORK / NOTIFY_EXIT — lifecycle logging

        case ES_EVENT_TYPE_NOTIFY_FORK:
            let childPid = audit_token_to_pid(msg.event.fork.child.pointee.audit_token)
            behaviorTracker?.recordFork(
                parentPid: pid, childPid: childPid, processPath: processPath
            )
            // Phase 6: record child exec in process tree
            processTree?.recordExec(pid: childPid, ppid: pid, path: processPath, args: [])
            // Never inspect a just-forked child's descriptors from the ES callback
            // queue. The child may already be suspended in AUTH_EXEC; proc_pidinfo
            // can then wait for that exec while this same queue is responsible for
            // answering it. Exec observation and its bounded retries collect the
            // directional pipe evidence after AUTH_EXEC has been answered.
            interactivePipelinePolicy.recordFork(
                childPID: childPid,
                parentPID: pid,
                standardInputPipeIdentifier: nil,
                standardOutputPipeIdentifier: nil,
                timestamp: Date()
            )
            // Keep lifecycle data inside the extension. Forwarding every fork
            // invalidates the app's observable timeline at system-wide rates.

        case ES_EVENT_TYPE_NOTIFY_EXIT:
            // Clean up timeline to prevent unbounded memory growth
            if tamperActorIdentity.signingID == "com.apple.ssh-add" || tamperActorIdentity.signingID == "com.apple.ssh-keygen" {
                var audit = actorAuditToken
                SecCodeResponsibleProcessIdentityResolver.shared.forgetSSH(pid: pid, audit: withUnsafeBytes(of: &audit) { Data($0) })
            }
            behaviorTracker?.cleanupExited(pid: pid)
            // Phase 6: mark process exit in tree
            let exitCode: Int32 = 0  // exit code not provided by notify_exit in this binding
            // Preserve AUTH_OPEN/exec evidence until earlier queued classifiers
            // have consumed it. A short-lived ssh-keygen otherwise loses argv
            // before its queued credential read is classified.
            processTree?.recordExit(pid: pid, exitCode: exitCode, afterPendingWorkOn: dispatchQueue)
            if tamperActorIdentity.teamID == TamperProtectionPolicy.nickTeamID,
               tamperActorIdentity.isValidIdentitySignature,
               tamperActorIdentity.signingID == "com.ehsanazish.nick",
               xpcServer?.consumeAuthenticatedAppExit(pid: pid) == true {
                let exit = intentionalAppExitRegistry?.consume(pid: pid)
                    ?? (intentional: false, signal: nil)
                if !exit.intentional {
                    let signal = exit.signal
                    dispatchQueue.async { [weak self] in
                        let event = ESEvent(
                            eventType: .notifyExit,
                            processPath: processPath,
                            pid: pid,
                            parentPid: parentPid,
                            filePath: nil,
                            decision: .notApplicable,
                            threat: .init(
                                threatName: "Nick was terminated unexpectedly",
                                threatFamily: "tamper",
                                isCodeSigned: true,
                                teamID: tamperActorIdentity.teamID,
                                signingID: tamperActorIdentity.signingID,
                                metadata: [
                                    "reason": "nick_unexpected_exit",
                                    "killerPID": signal.map { String($0.senderPID) } ?? "unknown",
                                    "killerPath": signal?.senderPath ?? "unknown",
                                    "signal": signal.map { String($0.signal) } ?? "unknown",
                                    "deliveryLevel": "inform"
                                ]
                            )
                        )
                        if let data = try? self?.encoder.encode(event) {
                            self?.xpcServer?.sendThreatToApp(data)
                        }
                    }
                }
            }

        case ES_EVENT_TYPE_NOTIFY_SIGNAL:
            // AUTH_SIGNAL owns enforcement and durable denial evidence. Keep
            // the notify subscription so permitted root/platform signals can
            // be correlated with a subsequent unexpected app exit in field logs.
            let signalEvent = msg.event.signal
            let targetPID = audit_token_to_pid(signalEvent.target.pointee.audit_token)
            let sender = (msg.version >= 9 ? signalEvent.instigator : nil)?.pointee ?? process
            intentionalAppExitRegistry?.recordSignal(
                targetPID: targetPID,
                context: .init(
                    senderPID: audit_token_to_pid(sender.audit_token),
                    senderPath: esString(sender.executable.pointee.path),
                    signal: Int32(signalEvent.sig),
                    observedAt: Date()
                )
            )

        // MARK: Apple-provided security signals

        case ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED:
            let detected = msg.event.xp_malware_detected.pointee
            let malware = esString(detected.malware_identifier)
            reportAppleSecurityEvent(
                type: .notifyXProtectMalwareDetected,
                actorPath: processPath,
                actorPID: pid,
                parentPID: parentPid,
                responsiblePID: responsiblePid,
                filePath: esString(detected.detected_path),
                title: malware.isEmpty ? "XProtect detected malware" : "XProtect detected \(malware)",
                family: "apple-xprotect",
                ruleTier: "protected",
                metadata: [
                    "appleEvent": "xprotect-malware-detected",
                    "signatureVersion": esString(detected.signature_version),
                    "incidentIdentifier": esString(detected.incident_identifier)
                ]
            )

        case ES_EVENT_TYPE_NOTIFY_XP_MALWARE_REMEDIATED:
            let remediated = msg.event.xp_malware_remediated.pointee
            let malware = esString(remediated.malware_identifier)
            let remediatedPID = remediated.remediated_process_audit_token.map {
                audit_token_to_pid($0.pointee)
            }
            reportAppleSecurityEvent(
                type: .notifyXProtectMalwareRemediated,
                actorPath: processPath,
                actorPID: pid,
                parentPID: parentPid,
                responsiblePID: remediatedPID ?? responsiblePid,
                filePath: esString(remediated.remediated_path),
                title: malware.isEmpty ? "XProtect remediation reported" : "XProtect remediated \(malware)",
                family: "apple-xprotect",
                ruleTier: "review",
                metadata: [
                    "appleEvent": "xprotect-malware-remediated",
                    "signatureVersion": esString(remediated.signature_version),
                    "incidentIdentifier": esString(remediated.incident_identifier),
                    "remediationAction": esString(remediated.action_type),
                    "remediationSucceeded": remediated.success ? "true" : "false",
                    "remediationResult": esString(remediated.result_description)
                ]
            )

        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD:
            let event = msg.event.btm_launch_item_add.pointee
            // BTM's event process is commonly `smd`. Attribute the change to
            // the recorded instigator, or the owning app when no instigator is
            // present, while the ES message still owns both process records.
            let actor = event.instigator ?? event.app
            let actorPID = actor.map { audit_token_to_pid($0.pointee.audit_token) } ?? pid
            let actorPath = actor.map { esString($0.pointee.executable.pointee.path) } ?? processPath
            let actorParentPID = actor.map { audit_token_to_pid($0.pointee.parent_audit_token) } ?? parentPid
            let appPID = event.app.map { audit_token_to_pid($0.pointee.audit_token) }
            let item = event.item.pointee
            let itemURL = esString(item.item_url)
            let itemPath = normalizedBTMItemPath(itemURL)
            let isLaunchDaemon = itemPath.lowercased().contains("/library/launchdaemons/")
            let launchItemKind = isLaunchDaemon ? "daemon"
                : (itemPath.lowercased().contains("/library/launchagents/") ? "agent" : "login-item")
            let appURL = esString(item.app_url)
            reportAppleSecurityEvent(
                type: .notifyBTMLaunchItemAdd,
                actorPath: actorPath,
                actorPID: actorPID,
                parentPID: actorParentPID,
                responsiblePID: appPID,
                filePath: itemPath,
                title: "Background item added",
                family: "apple-background-task-management",
                ruleTier: isLaunchDaemon ? "protected" : "review",
                metadata: [
                    "appleEvent": "background-item-added",
                    "reason": "background-item-added",
                    "launchItemKind": launchItemKind,
                    "signalSeverity": isLaunchDaemon ? "high" : "medium",
                    "itemURL": itemURL,
                    "persistencePath": itemPath,
                    "launchItemLabel": URL(fileURLWithPath: itemPath).deletingPathExtension().lastPathComponent,
                    "instigatorName": ESCallbackPath.basename(actorPath),
                    "appURL": appURL,
                    "btmAppName": normalizedBTMAppName(appURL),
                    "executablePath": esString(event.executable_path),
                    "managed": item.managed ? "true" : "false",
                    "legacy": item.legacy ? "true" : "false"
                ]
            )

        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_REMOVE:
            let event = msg.event.btm_launch_item_remove.pointee
            let actor = event.instigator ?? event.app
            let actorPID = actor.map { audit_token_to_pid($0.pointee.audit_token) } ?? pid
            let actorPath = actor.map { esString($0.pointee.executable.pointee.path) } ?? processPath
            let actorParentPID = actor.map { audit_token_to_pid($0.pointee.parent_audit_token) } ?? parentPid
            let appPID = event.app.map { audit_token_to_pid($0.pointee.audit_token) }
            let item = event.item.pointee
            let itemURL = esString(item.item_url)
            let itemPath = normalizedBTMItemPath(itemURL)
            let lowerItemPath = itemPath.lowercased()
            let launchItemKind = lowerItemPath.contains("/library/launchdaemons/") ? "daemon"
                : (lowerItemPath.contains("/library/launchagents/") ? "agent" : "login-item")
            let appURL = esString(item.app_url)
            reportAppleSecurityEvent(
                type: .notifyBTMLaunchItemRemove,
                actorPath: actorPath,
                actorPID: actorPID,
                parentPID: actorParentPID,
                responsiblePID: appPID,
                filePath: itemPath,
                title: "Background item removed",
                family: "apple-background-task-management",
                ruleTier: "observed",
                metadata: [
                    "appleEvent": "background-item-removed",
                    "deliveryLevel": "inform",
                    "launchItemKind": launchItemKind,
                    "itemURL": itemURL,
                    "persistencePath": itemPath,
                    "launchItemLabel": URL(fileURLWithPath: itemPath).deletingPathExtension().lastPathComponent,
                    "instigatorName": ESCallbackPath.basename(actorPath),
                    "appURL": appURL,
                    "btmAppName": normalizedBTMAppName(appURL),
                    "managed": item.managed ? "true" : "false",
                    "legacy": item.legacy ? "true" : "false"
                ]
            )

        case ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE:
            let event = msg.event.gatekeeper_user_override.pointee
            let targetPath: String
            if event.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH {
                targetPath = esString(event.file.file_path)
            } else {
                targetPath = esString(event.file.file.pointee.path)
            }
            reportAppleSecurityEvent(
                type: .notifyGatekeeperUserOverride,
                actorPath: processPath,
                actorPID: pid,
                parentPID: parentPid,
                responsiblePID: responsiblePid,
                filePath: targetPath,
                title: "Gatekeeper override used",
                family: "apple-gatekeeper",
                ruleTier: "review",
                metadata: ["appleEvent": "gatekeeper-user-override"]
            )

        // MARK: NOTIFY_MOUNT — Phase 5: scan external volumes

        case ES_EVENT_TYPE_NOTIFY_MOUNT:
            // Extract mount point from the statfs struct.
            // f_mntonname is a fixed-size C char array — read via pointer bytes.
            let mountPoint: String = withUnsafeBytes(of: msg.event.mount.statfs.pointee.f_mntonname) { ptr in
                String(cString: ptr.baseAddress!.assumingMemoryBound(to: CChar.self))
            }
            let mountDiagnosticID = USBMountDiagnostics.shared.received(path: mountPoint)
            if let usbScanner {
                usbScanner.handleMount(volumePath: mountPoint, diagnosticID: mountDiagnosticID)
            } else {
                USBMountDiagnostics.shared.update(mountDiagnosticID, stage: "scanner-unavailable", finished: true)
            }

        case ES_EVENT_TYPE_NOTIFY_UNMOUNT:
            let mountPoint: String = withUnsafeBytes(of: msg.event.unmount.statfs.pointee.f_mntonname) { ptr in
                String(cString: ptr.baseAddress!.assumingMemoryBound(to: CChar.self))
            }
            usbScanner?.handleUnmount(volumePath: mountPoint)

        // MARK: NOTIFY_TCC_MODIFY — Phase 5: privacy permission changes (macOS 15.4+)

        case ES_EVENT_TYPE_NOTIFY_TCC_MODIFY:
            let tcc         = msg.event.tcc_modify.pointee
            let service     = esString(tcc.service)
            let identity    = esString(tcc.identity)
            // identity_type tells us whether identity is a bundle ID or executable path
            let appBundleID = tcc.identity_type == ES_TCC_IDENTITY_TYPE_BUNDLE_ID ? identity : ""
            let appPath     = tcc.identity_type == ES_TCC_IDENTITY_TYPE_EXECUTABLE_PATH ? identity : ""
            let isGranted   = (tcc.right == ES_TCC_AUTHORIZATION_RIGHT_ALLOWED)
            let instigatorPID = audit_token_to_pid(tcc.instigator_token)
            let instigatorPath = tcc.instigator.map {
                esString($0.pointee.executable.pointee.path)
            } ?? processPath
            let instigatorParentPID = tcc.instigator.map {
                audit_token_to_pid($0.pointee.parent_audit_token)
            } ?? parentPid
            let tccResponsiblePID = tcc.responsible_token.map {
                audit_token_to_pid($0.pointee)
            } ?? responsiblePid
            dispatchQueue.async { [weak self] in
                self?.reportTCCChange(
                    service: service,
                    appBundleID: appBundleID,
                    appPath: appPath,
                    isGranted: isGranted,
                    instigatorPath: instigatorPath,
                    instigatorPID: instigatorPID,
                    instigatorParentPID: instigatorParentPID,
                    responsiblePID: tccResponsiblePID
                )
            }

        default:
            // For any unhandled AUTH event, allow immediately.
            if msg.action_type == ES_ACTION_TYPE_AUTH {
                respond(to: message, allow: true)
            }
        }
    }

    private func reportTCCChange(
        service: String,
        appBundleID: String,
        appPath: String,
        isGranted: Bool,
        instigatorPath: String,
        instigatorPID: Int32,
        instigatorParentPID: Int32,
        responsiblePID: Int32
    ) {
        let action = isGranted ? "granted" : "revoked"
        let dedupKey = "\(appBundleID)|\(appPath)|\(service)|\(action)"
        let now = Date()
        let duplicate = tccEventLock.withLock { () -> Bool in
            recentTCCEvents = recentTCCEvents.filter { now.timeIntervalSince($0.value) <= 5 }
            if let previous = recentTCCEvents[dedupKey], now.timeIntervalSince(previous) <= 5 {
                return true
            }
            recentTCCEvents[dedupKey] = now
            return false
        }
        guard !duplicate else { return }

        let identity = SecCodeResponsibleProcessIdentityResolver.shared.identity(
            pid: instigatorPID,
            pathHint: instigatorPath
        )
        let validatedAppleClient = TCCAffectedClientTrustPolicy.isValidatedAppleClient(
            appBundleID: appBundleID,
            appPath: appPath,
            liveBundleID: identity?.bundleID,
            livePath: identity?.path,
            liveIsValidatedApple: identity.map {
                $0.signing == .applePlatform || $0.signing == .appleSigned
            } ?? false,
            validateApplePath: Self.validatesTCCAppleCode(at:)
        )
        let affectsNick = appBundleID == "com.ehsanazish.nick" || appPath.contains("/Nick.app/")
        let affectedName = affectsNick ? "Nick" : TCCAffectedClientTrustPolicy.affectedClientName(
            appBundleID: appBundleID, appPath: appPath,
            actorBundleID: identity?.bundleID, actorPath: identity?.path, actorName: identity?.name
        )

        var metadata = [
            "appleEvent": "tcc-permission-modified",
            "service": service,
            "appBundleID": appBundleID,
            "appPath": appPath,
            "changeType": action,
            "affectedAppName": affectedName,
            "nickPermissionLost": affectsNick && !isGranted ? "true" : "false"
        ]

        let disposition = TCCAffectedClientTrustPolicy.disposition(
            validatedAppleClient: validatedAppleClient,
            isGranted: isGranted,
            service: service,
            affectsNick: affectsNick
        )

        if disposition == .timelineOnly {
            // Apple installers and system components receive short-lived TCC
            // revocations during normal package work. Preserve them in the
            // event timeline without creating a review item. Sensitive grants
            // never take this path, even when the client is Apple-signed.
            metadata["timelineOnly"] = "true"
            pushEvent(ESEvent(
                eventType: .notifyTCCModify,
                processPath: instigatorPath,
                pid: instigatorPID,
                parentPid: instigatorParentPID,
                filePath: appPath.isEmpty ? nil : appPath,
                decision: .notApplicable
            ))
            return
        }

        let actionable = disposition == .actionable
        metadata["deliveryLevel"] = actionable ? "interrupt" : "inform"
        if affectsNick && !isGranted { metadata["openSettingsAction"] = "true" }
        reportAppleSecurityEvent(
            type: .notifyTCCModify,
            actorPath: instigatorPath,
            actorPID: instigatorPID,
            parentPID: instigatorParentPID,
            responsiblePID: responsiblePID,
            filePath: appPath.isEmpty ? nil : appPath,
            title: "Privacy permission \(action)",
            family: "apple-tcc",
            ruleTier: actionable ? "review" : "observed",
            metadata: metadata
        )
    }

    /// Validates the affected executable reported by TCC itself. No executable
    /// name, bundle identifier prefix, or filesystem layout is proof of Apple
    /// ownership.
    private static func validatesTCCAppleCode(at path: String) -> Bool {
        ESCallbackSafetyGuard.requireOffCallbackThread("SecStaticCode validation")
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(
            URL(fileURLWithPath: path) as CFURL,
            [],
            &code
        ) == errSecSuccess, let code else { return false }

        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(
            "anchor apple" as CFString,
            [],
            &requirement
        ) == errSecSuccess, let requirement else { return false }

        let flags = SecCSFlags(rawValue: kSecCSStrictValidate | kSecCSCheckAllArchitectures)
        return SecStaticCodeCheckValidity(code, flags, requirement) == errSecSuccess
    }

    /// Converts Apple-authored Endpoint Security notifications into the same
    /// durable finding channel used by Nick's detectors. Attribution is
    /// captured here, while the process ancestry is still available.
    private func reportAppleSecurityEvent(
        type: ESEventType,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        responsiblePID: Int32?,
        filePath: String?,
        title: String,
        family: String,
        ruleTier: String,
        metadata: [String: String]
    ) {
        dispatchQueue.async { [weak self] in
            self?.reportAppleSecurityEventOffCallbackQueue(
                type: type,
                actorPath: actorPath,
                actorPID: actorPID,
                parentPID: parentPID,
                responsiblePID: responsiblePID,
                filePath: filePath,
                title: title,
                family: family,
                ruleTier: ruleTier,
                metadata: metadata
            )
        }
    }

    private func reportAppleSecurityEventOffCallbackQueue(
        type: ESEventType,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        responsiblePID: Int32?,
        filePath: String?,
        title: String,
        family: String,
        ruleTier: String,
        metadata: [String: String]
    ) {
        var evidence = metadata
        evidence["reason"] = metadata["appleEvent"] ?? "apple-security-event"
        evidence["rule"] = metadata["appleEvent"] ?? "apple-security-event"
        evidence["ruleTier"] = ruleTier
        evidence["detectionKind"] = "apple-security-event"
        if let attribution = processTree?.responsibleApp(
            actorPID: actorPID,
            responsiblePID: responsiblePID,
            resolver: SecCodeResponsibleProcessIdentityResolver.shared
        ) {
            evidence.merge(attribution.metadata) { current, _ in current }
        }
        reportThreat(ESEvent(
            eventType: type,
            processPath: actorPath,
            pid: actorPID,
            parentPid: parentPID,
            filePath: filePath,
            decision: .notApplicable,
            threat: ESEvent.ThreatContext(
                threatName: title,
                threatFamily: family,
                metadata: evidence
            )
        ))
    }

    // Accessed only on the serial event handler queue.
    private var lastRansomwareReport: [String: (
        date: Date, writer: ProcessInstanceIdentity?,
        response: RansomwareTerminationPolicy.WriterResponse, count: Int
    )] = [:]

    // MARK: - Exec helpers

    /// Largest image hashed before a first launch is answered.
    static let preLaunchHashLimit: Int64 = 32 * 1_024 * 1_024

    private let preLaunchQueue = DispatchQueue(
        label: "com.ehsanazish.nick.NickExtension.prelaunch",
        qos: .userInteractive,
        attributes: .concurrent,
        autoreleaseFrequency: .workItem
    )

    /// Use the same deadline budget as pre-launch hashing. On timeout allow
    /// this operation; never turn unavailable validation into a false denial.
    private func deferCredentialAuthorization(message: UnsafePointer<es_message_t>, actorPath: String) {
        guard let client = esClient else { return }
        CredentialAuthDiagnostics.shared.count(.credentialDeferred)
        let retained = RetainedMessage(message, client: client, diagnosticScope: .credentialRetained)
        let budget = Self.preLaunchBudgetNanoseconds(deadline: message.pointee.deadline)
        retained.armWatchdog(at: .now() + .nanoseconds(Int(budget)))
        let enqueuedAt = CredentialAuthDiagnostics.now
        preLaunchQueue.async { [self] in
            let workStarted = CredentialAuthDiagnostics.shared.begin(.credentialWork)
            CredentialAuthDiagnostics.shared.observe(.credentialQueueWait, nanoseconds: workStarted >= enqueuedAt ? workStarted - enqueuedAt : 0)
            defer { CredentialAuthDiagnostics.shared.end(.credentialWork, since: workStarted) }
            guard !retained.isFinished else { return }
            pauseSyntheticWorker(message: retained.pointer, scope: .credential)
            guard !retained.isFinished else { return }
            _ = DeveloperIDTrustValidator.shared.isValidatedDistribution(path: actorPath)
            var hash = retained.pointer.pointee.process.pointee.cdhash
            let cdhash = withUnsafeBytes(of: &hash) { Data($0) }
            DeveloperIDTrustValidator.shared.prepareOwningApp(path: actorPath, actorHash: cdhash,
                actorTeam: esOptionalString(retained.pointer.pointee.process.pointee.team_id))
            guard !retained.isFinished else { return }
            guard DeveloperIDTrustValidator.shared.distributionStatus(cdhash: cdhash) != nil else {
                _ = retained.submit(allow: true)
                return
            }
            // Re-evaluate unchanged OPEN policy without reserving the reply.
            // The watchdog can still win while policy/cache/registry work runs.
            handle(message: retained.pointer, deferredResponse: { retained.submit(allow: $0)?.accepted == true })
        }
    }

    /// Message and responder survive worker/timer races. Only submission, not
    /// validation or policy work, reserves ownership. No concurrent ES calls.
    private final class RetainedMessage: @unchecked Sendable {
        let pointer: UnsafePointer<es_message_t>
        private let reply = DeferredAuthReply()
        private let client: EndpointSecurityClient
        private let timerLock = NSLock()
        private var timers: Set<UInt64> = []
        private let diagnosticScope: CredentialAuthDiagnostics.Scope
        private let diagnosticStarted: UInt64
        private let onFinal: ((DeferredAuthReply.Attempt) -> Void)?
        var isFinished: Bool { reply.isFinished }

        init(_ pointer: UnsafePointer<es_message_t>, client: EndpointSecurityClient,
             diagnosticScope: CredentialAuthDiagnostics.Scope,
             onFinal: ((DeferredAuthReply.Attempt) -> Void)? = nil) {
            self.client = client; self.onFinal = onFinal
            self.diagnosticScope = diagnosticScope
            self.diagnosticStarted = CredentialAuthDiagnostics.shared.begin(diagnosticScope)
            self.pointer = pointer
            EndpointSecurityClient.pendingAuth.phase(EndpointSecurityClient.diagnosticKey(pointer),
                diagnosticScope == .credentialRetained ? .credentialValidation : .prelaunchHash)
            es_retain_message(pointer)
        }
        deinit {
            es_release_message(pointer)
            CredentialAuthDiagnostics.shared.end(diagnosticScope, since: diagnosticStarted)
        }
        func armWatchdog(at deadline: DispatchTime) {
            let credential = diagnosticScope == .credentialRetained
            CredentialAuthDiagnostics.shared.count(credential ? .credentialWatchdogScheduled : .prelaunchWatchdogScheduled)
            let token = AuthWatchdogScheduler.shared.schedule(at: deadline) { [self] in
                CredentialAuthDiagnostics.shared.count(credential ? .credentialWatchdogFired : .prelaunchWatchdogFired)
                let now = CredentialAuthDiagnostics.now
                CredentialAuthDiagnostics.shared.observe(credential ? .credentialWatchdogDelay : .prelaunchWatchdogDelay,
                    nanoseconds: now > deadline.uptimeNanoseconds ? now - deadline.uptimeNanoseconds : 0)
                _ = submit(allow: true, watchdog: true)
            }
            if let token { timerLock.withLock { _ = timers.insert(token) } }
            if isFinished { cancelTimers() }
        }
        private func cancelTimers() {
            let ids = timerLock.withLock { () -> Set<UInt64> in let ids = timers; timers.removeAll(); return ids }
            for id in ids { AuthWatchdogScheduler.shared.cancel(id) }
        }
        @discardableResult
        func submit(allow: Bool, watchdog: Bool = false) -> DeferredAuthReply.Attempt? {
            let credential = diagnosticScope == .credentialRetained
            let result = reply.submit(source: watchdog ? .watchdog : .worker, allow: allow) { decision, attempt in
                EndpointSecurityClient.pendingAuth.phase(EndpointSecurityClient.diagnosticKey(pointer),
                    watchdog ? .watchdogClaimed : .workerClaimed)
                CredentialAuthDiagnostics.shared.count(credential
                    ? (watchdog ? .credentialWatchdogWon : .credentialWorkWon)
                    : (watchdog ? .prelaunchWatchdogWon : .prelaunchWorkWon))
                switch client.respondResult(to: pointer, allow: decision, isRetry: attempt > 1) {
                case ES_RESPOND_RESULT_SUCCESS?: return .accepted
                case ES_RESPOND_RESULT_ERR_INTERNAL?: return .communicationFailure
                default: return .terminalFailure
                }
            }
            guard let result else {
                CredentialAuthDiagnostics.shared.count(credential ? .credentialClaimLost : .prelaunchClaimLost)
                return nil
            }
            if result.final {
                cancelTimers()
                onFinal?(result)
            } else {
                // One bounded communication-error retry, same decision, on the
                // independent watchdog thread. Other ES errors are terminal.
                armWatchdog(at: .now() + .milliseconds(1))
            }
            return result
        }
    }

    /// Unchanged curated hash and timeout decisions. All potentially blocking
    /// computation precedes reply arbitration; watchdog never executes completion.
    private func respondAfterPreLaunchHash(
        message: UnsafePointer<es_message_t>, path: String, identity: FileIdentity,
        scanner: FileScanner, completion: @escaping (Bool, ScanCache.Entry?) -> Void
    ) {
        guard let client = esClient else { return }
        CredentialAuthDiagnostics.shared.count(.prelaunchDeferred)
        let budget = Self.preLaunchBudgetNanoseconds(deadline: message.pointee.deadline)
        let retained = RetainedMessage(message, client: client, diagnosticScope: .prelaunchRetained,
            onFinal: { [self] result in
                preLaunchQueue.async {
                    let timeoutAllow = result.allow && (result.source == .watchdog || budget <= 50_000_000)
                    completion(result.accepted && !result.allow,
                        timeoutAllow ? nil : scanner.cache.lookup(path: path, identity: identity))
                }
            })
        guard budget > 50_000_000 else {
            _ = retained.submit(allow: true)
            return
        }
        retained.armWatchdog(at: .now() + .nanoseconds(Int(budget)))
        let enqueuedAt = CredentialAuthDiagnostics.now
        preLaunchQueue.async {
            let started = CredentialAuthDiagnostics.shared.begin(.prelaunchWork)
            CredentialAuthDiagnostics.shared.observe(.prelaunchQueueWait, nanoseconds: started >= enqueuedAt ? started - enqueuedAt : 0)
            defer { CredentialAuthDiagnostics.shared.end(.prelaunchWork, since: started) }
            guard !retained.isFinished else { return }
            self.pauseSyntheticWorker(message: retained.pointer, scope: .prelaunch)
            guard !retained.isFinished else { return }
            let match = scanner.preLaunchHashMatch(path: path, identity: identity)
            let blocked = scanner.allowsEnforcement(of: match)
            _ = retained.submit(allow: !blocked)
        }
    }

    private func pauseSyntheticWorker(message: UnsafePointer<es_message_t>, scope: SyntheticWorkerDelay.Scope) {
#if NICK_PRIVATE_DIAGNOSTICS
        let process = scope == .credential ? message.pointee.process.pointee : message.pointee.event.exec.target.pointee
        guard esOptionalString(process.signing_id) == SyntheticWorkerDelay.helperID,
              esOptionalString(process.team_id) == "UXGW5V3BY6" else { return }
        var hash = process.cdhash
        let cdhash = withUnsafeBytes(of: &hash) { $0.map { String(format: "%02x", $0) }.joined() }
        let helperPath = esString(process.executable.pointee.path)
        let target = scope == .credential ? esString(message.pointee.event.open.file.pointee.path) : helperPath
        PrivateWorkerDelay.shared.pauseIfRequested(.init(
            build: Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String ?? "",
            signingID: esOptionalString(process.signing_id), teamID: esOptionalString(process.team_id), cdhash: cdhash,
            identityValid: SyntheticWorkerDelay.hasValidSignedIdentity(process.codesigning_flags),
            helperPath: helperPath, targetPath: target, scope: scope))
#endif
    }

    /// Converts the ES deadline (mach absolute time) into the time this
    /// handler may spend before answering.
    private static func preLaunchBudgetNanoseconds(deadline: UInt64) -> UInt64 {
        var timebase = mach_timebase_info_data_t()
        mach_timebase_info(&timebase)
        let now = mach_absolute_time()
        guard deadline > now, timebase.denom != 0 else { return 0 }
        let remainingNanoseconds = (deadline - now).multipliedReportingOverflow(by: UInt64(timebase.numer))
        guard !remainingNanoseconds.overflow else { return 2_000_000_000 }
        return min(remainingNanoseconds.partialValue / UInt64(timebase.denom) / 2, 2_000_000_000)
    }

    /// Everything that happens after an exec was answered.
    private func observeExec(
        targetPath: String,
        processPath: String,
        pid: Int32,
        parentPid: Int32,
        trustedSigner: Bool,
        targetIsPlatformBinary: Bool,
        targetCodeIdentity: ProcessTree.ProcessCodeIdentity,
        targetCodeHash: Data,
        scanFirst: Bool,
        blocked: Bool,
        verdict: ScanCache.Entry?,
        teamID: String?,
        signingID: String?,
        arguments: [String],
        responsiblePID: Int32?,
        processIdentity: ProcessInstanceIdentity,
        executableInstance: ProcessInstanceIdentity
    ) {
        var verdict = verdict
        // Skip the content scan only for identity-signed code outside
        // staging/persistence locations. Ad-hoc and unsigned images, and
        // anything run from a high-risk location, are scanned.
        if scanFirst,
           ExecutionTrustPolicy.shouldScanOnExec(path: targetPath, hasTrustedSigner: trustedSigner) {
            _ = fileScanner?.scan(filePath: targetPath)
            verdict = verdict ?? fileScanner?.cache.lookup(path: targetPath)
        }

        behaviorTracker?.record(
            pid: pid, processPath: processPath,
            eventType: .processExec, detail: targetPath
        )
        processTree?.recordExec(pid: pid, ppid: parentPid, path: targetPath, args: arguments,
                                identity: targetCodeIdentity, codeHash: targetCodeHash, pidVersion: executableInstance.pidVersion)
        tamperProtection?.handleExecEvent(execPath: targetPath, pid: pid, args: arguments)

        let lolbinFinding = LOLBinExecutionPolicy.finding(
            executablePath: targetPath,
            arguments: arguments
        )
        let pipelineEvidence = processPipeEvidenceProvider(pid)
        let quarantineCandidate = Self.quarantinedExecutionCandidate(
            executablePath: targetPath,
            arguments: arguments,
            executableHasTrustedSigner: trustedSigner,
            executableCodeHash: targetCodeHash
        )
        let candidateHasTrustedSigner = quarantineCandidate == targetPath ? trustedSigner : false
        let hasUntrustedQuarantineOrigin = quarantineCandidate != nil
        let quarantineExecutionSeverity = ExecutionTrustPolicy.quarantinedExecutionSeverity(
            hasTrustedSigner: candidateHasTrustedSigner,
            hasQuarantineOrigin: hasUntrustedQuarantineOrigin,
            parentIsInterpreter: Self.isInterpreter(processPath) || Self.isInterpreter(targetPath),
            parentHasNetworkSocket: pipelineEvidence.hasNetworkSocket
        )
        let quarantinedUntrustedExecution = quarantineExecutionSeverity != nil
        let pipelineObservation = InteractiveShellPipelinePolicy.Observation(
            pid: pid,
            parentPID: parentPid,
            executablePath: targetPath,
            arguments: arguments,
            standardInputPipeIdentifier: pipelineEvidence.standardInputPipeIdentifier,
            standardOutputPipeIdentifier: pipelineEvidence.standardOutputPipeIdentifier,
            hasNetworkSocket: pipelineEvidence.hasNetworkSocket,
            codeIdentityValidated: trustedSigner,
            signingIdentifier: signingID,
            timestamp: Date()
        )
        let interactivePipelineFinding = interactivePipelinePolicy.observe(pipelineObservation)
        let attribution = processTree?.responsibleApp(
            actorPID: pid,
            responsiblePID: responsiblePID,
            resolver: SecCodeResponsibleProcessIdentityResolver.shared
        )
        let credentialFinding = CredentialAccessPolicy.findingForExec(
            executablePath: targetPath,
            arguments: arguments,
            responsibleIdentity: attribution?.app.map(Self.credentialIdentity)
        )
        if let credentialFinding,
           CredentialAccessPolicy.armsKeychainCorrelation(reason: credentialFinding.reason) {
            credentialReportLock.withLock {
                let chainKey = self.credentialChainKey(attribution: attribution, actorPID: pid)
                recentKeychainCommands[chainKey] = .init(
                    chainKey: chainKey,
                    armedAt: Date(),
                    processPID: processIdentity.pid,
                    processPIDVersion: processIdentity.pidVersion
                )
            }
        }
        let behaviorTitle = credentialFinding?.title
            ?? lolbinFinding?.title
            ?? interactivePipelineFinding.map {
                $0.reason == "decoded_payload_interpreter"
                    ? "Decoded payload sent to an interpreter"
                    : "Download-to-shell command detected"
            }
            ?? (quarantinedUntrustedExecution ? "Quarantined untrusted code executed" : nil)
        let behaviorFamily = credentialFinding != nil
            ? "credential-access"
            : (quarantinedUntrustedExecution ? "execution-provenance" : "lolbin-behavior")
        let responsibleChainValidated = attribution?.app.map {
            $0.signing == .signed || $0.signing == .applePlatform
        } ?? false

        pushEvent(ESEvent(
            eventType:   .authExec,
            processPath: targetPath,
            pid:         pid,
            parentPid:   parentPid,
            filePath:    targetPath,
            decision:    blocked ? .deny : .allow,
            threat:      ESEvent.ThreatContext(
                sha256:       verdict?.hash,
                threatName:   verdict?.threatName ?? behaviorTitle,
                threatFamily: verdict?.threatFamily ?? (behaviorTitle == nil ? nil : behaviorFamily),
                isCodeSigned: trustedSigner,
                teamID: teamID,
                signingID: signingID,
                metadata: credentialFinding.map { finding in
                    let delivery = CredentialAccessPolicy.deliveryProfile(
                        for: finding,
                        actorIdentityValidated: trustedSigner,
                        responsibleChainValidated: responsibleChainValidated
                    )
                    var metadata = [
                        "reason": finding.reason,
                        "rule": finding.reason,
                        "ruleTier": delivery.tier,
                        "detectionKind": "credential-access",
                        "signalSeverity": delivery.severity,
                        "credentialStore": finding.store.rawValue,
                        "deliveryLevel": delivery.deliveryLevel
                    ]
                    if finding.reason == "keychain_dump" {
                        metadata.merge(CredentialAccessPolicy.keychainCommandEvidence(arguments: arguments)) { current, _ in current }
                    }
                    if let attribution {
                        metadata.merge(attribution.metadata) { current, _ in current }
                    }
                    return metadata
                } ?? lolbinFinding.map { finding in
                    let validatedSameChain = trustedSigner
                        && (attribution?.app?.signing == .signed
                            || attribution?.app?.signing == .applePlatform)
                    let scopedUpdaterMaintenance = finding.reason == "quarantine_removal"
                        && targetIsPlatformBinary && signingID == "com.apple.xattr"
                        && attribution?.app?.bundleID == "com.google.GoogleUpdater"
                        && attribution?.app?.teamID == "EQHXZ8M8AV"
                        && attribution?.app.map {
                            LOLBinExecutionPolicy.isScopedGoogleUpdaterQuarantineRemoval(
                                arguments: arguments, updaterExecutable: $0.path
                            ) || LOLBinExecutionPolicy.isScopedChromeQuarantineRemoval(
                                arguments: arguments,
                                validatedTargetTeam: arguments.last == "/Applications/Google Chrome.app"
                                    ? DeveloperIDTrustValidator.shared.validatedDistributionTeam(path: "/Applications/Google Chrome.app")
                                    : nil
                            )
                        } == true
                    let effectiveTier = LOLBinExecutionPolicy.effectiveTier(
                        for: finding,
                        actorIdentityValidated: trustedSigner,
                        responsibleChainValidated: validatedSameChain,
                        hasNetworkOrigin: pipelineEvidence.hasNetworkSocket
                            || interactivePipelineFinding != nil,
                        hasQuarantineOrigin: Self.hasQuarantineOrigin(at: targetPath),
                        isAppleCrashDiagnostics: targetIsPlatformBinary
                            && signingID == "com.apple.system_profiler"
                            && attribution?.app?.bundleID == "com.apple.ProblemReporter"
                            && (attribution?.app?.signing == .appleSigned
                                || attribution?.app?.signing == .applePlatform),
                        isScopedUpdaterMaintenance: scopedUpdaterMaintenance
                    )
                    let ruleTier = effectiveTier.rawValue
                    let signalSeverity = effectiveTier == .observed
                        ? "info"
                        : (effectiveTier == .review ? "medium" : finding.severity)
                    var metadata = [
                        "reason": finding.reason,
                        "rule": finding.reason,
                        "ruleTier": ruleTier,
                        "detectionKind": "lolbin-behavior",
                        "signalSeverity": signalSeverity,
                        "deliveryLevel": effectiveTier == .observed ? "silent" : "inform",
                        "execTargetPath": targetPath
                    ]
                    if let matchedCommand = finding.matchedCommand {
                        metadata["matchedCommand"] = matchedCommand
                    }
                    if let attribution {
                        metadata.merge(attribution.metadata) { current, _ in current }
                    }
                    return metadata
                } ?? interactivePipelineFinding.map { finding in
                    var metadata = [
                        "reason": finding.reason,
                        "rule": finding.reason,
                        "ruleTier": "protected",
                        "detectionKind": "lolbin-behavior",
                        "signalSeverity": "critical",
                        "signalConfidence": finding.confidence,
                        "matchedCommand": finding.matchedCommand,
                        "execTargetPath": targetPath
                    ]
                    if let attribution {
                        metadata.merge(attribution.metadata) { current, _ in current }
                    }
                    return metadata
                } ?? (quarantinedUntrustedExecution ? {
                    var metadata = [
                        "reason": "quarantine_executable",
                        "rule": "quarantine_executable",
                        "ruleTier": "review",
                        "detectionKind": "executable-provenance",
                        "signalSeverity": quarantineExecutionSeverity ?? "medium",
                        "execTargetPath": quarantineCandidate ?? targetPath,
                        "quarantineOrigin": "true"
                    ]
                    if let attribution {
                        metadata.merge(attribution.metadata) { current, _ in current }
                    }
                    return metadata
                }() : nil)
            )
        ), actorInstance: blocked ? nil : executableInstance)
        if interactivePipelineFinding == nil,
           interactivePipelinePolicy.shouldRetry(pipelineObservation) {
            scheduleInteractivePipelineRetries(
                observation: pipelineObservation,
                responsiblePID: responsiblePID
            )
        }
    }

    private func scheduleInteractivePipelineRetries(
        observation: InteractiveShellPipelinePolicy.Observation,
        responsiblePID: Int32?
    ) {
        for delay in [0.02, 0.10, 0.30, 0.75] {
            dispatchQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
                guard let self else { return }
                let evidence = self.processPipeEvidenceProvider(observation.pid)
                let retry = InteractiveShellPipelinePolicy.Observation(
                    pid: observation.pid,
                    parentPID: observation.parentPID,
                    executablePath: observation.executablePath,
                    arguments: observation.arguments,
                    standardInputPipeIdentifier: evidence.standardInputPipeIdentifier,
                    standardOutputPipeIdentifier: evidence.standardOutputPipeIdentifier,
                    hasNetworkSocket: evidence.hasNetworkSocket,
                    codeIdentityValidated: observation.codeIdentityValidated,
                    signingIdentifier: observation.signingIdentifier,
                    timestamp: Date()
                )
                guard let finding = self.interactivePipelinePolicy.observe(retry) else { return }
                var metadata = [
                    "reason": finding.reason,
                    "rule": finding.reason,
                    "ruleTier": "protected",
                    "detectionKind": "lolbin-behavior",
                    "signalSeverity": "critical",
                    "signalConfidence": finding.confidence,
                    "matchedCommand": finding.matchedCommand,
                    "execTargetPath": observation.executablePath
                ]
                if let attribution = self.processTree?.responsibleApp(
                    actorPID: observation.pid,
                    responsiblePID: responsiblePID,
                    resolver: SecCodeResponsibleProcessIdentityResolver.shared
                ) {
                    metadata.merge(attribution.metadata) { current, _ in current }
                }
                self.reportThreat(ESEvent(
                    eventType: .authExec,
                    processPath: observation.executablePath,
                    pid: observation.pid,
                    parentPid: observation.parentPID,
                    filePath: observation.executablePath,
                    decision: .allow,
                    threat: .init(
                        threatName: "Download-to-shell command detected",
                        threatFamily: "lolbin-behavior",
                        metadata: metadata
                    )
                ))
            }
        }
    }

    /// Cheap file metadata guards before certificate/signing-information work.
    /// Replacing either the executable or bundle metadata invalidates enrichment.
    private static func containingAppObservationStamp(_ bundle: String) -> String? {
        let info = bundle + "/Contents/Info.plist"
        guard let attributes = try? FileManager.default.attributesOfItem(atPath: info),
              let data = FileManager.default.contents(atPath: info),
              let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let executable = plist["CFBundleExecutable"] as? String,
              !executable.isEmpty, !executable.contains("/"), executable != ".", executable != "..",
              let binary = try? FileManager.default.attributesOfItem(atPath: bundle + "/Contents/MacOS/" + executable) else { return nil }
        let fields: [FileAttributeKey] = [.systemNumber, .systemFileNumber, .size, .modificationDate, .creationDate]
        return [attributes, binary].map { row in fields.map { String(describing: row[$0]) }.joined(separator: "|") }.joined(separator: ";")
    }

    private func observeCredentialStoreOpen(
        store: CredentialAccessPolicy.Store,
        path: String,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        responsiblePID: Int32?,
        processIdentity: ProcessInstanceIdentity,
        actorIdentity: TamperActorIdentity,
        actorUID: UInt32,
        actorDistributionValidated: Bool,
        sshReadOwner: (actor: UInt32, file: UInt32)?,
        sshArguments: [String]?, observationTicket: CredentialObservationGate.Ticket
    ) {
        #if DEBUG
        // Pin both queue ownership and serial execution. Changing this worker
        // to concurrent makes ordinary blocks fail this barrier precondition.
        dispatchPrecondition(condition: .onQueueAsBarrier(dispatchQueue))
        #endif
        var delayedReview = false
        defer { if !delayedReview { credentialObservationGate.finish(observationTicket) } }
        EndpointSecurityClient.healthMetrics.recordCredentialOpenEvaluation()
        if store == .browserCookies, actorDistributionValidated,
           CredentialAccessPolicy.isRoutineOwnedHelperCookieOpen(
                path: path, actorPath: actorPath, actor: Self.credentialIdentity(actorIdentity),
                actorUID: actorUID, fileUID: observationTicket.key.owner,
                homeDirectory: UserHomeDirectoryResolver.homeDirectory(for:),
                validatedContainingApp: { bundle in
                    self.helperContainingAppCache.identity(helperHash: observationTicket.key.actorHash, appPath: bundle,
                        stamp: Self.containingAppObservationStamp,
                        validate: DeveloperIDTrustValidator.shared.validatedDistributionIdentity(path:))
                }
           ) { return }
        let attribution = processTree?.responsibleApp(
            actorPID: actorPID,
            responsiblePID: responsiblePID,
            resolver: SecCodeResponsibleProcessIdentityResolver.shared
        )
        let parentIdentity = store != .sshPrivateKey && parentPID > 1
            ? SecCodeResponsibleProcessIdentityResolver.shared.identity(pid: parentPID, pathHint: nil)
            : nil
        let parentIsValidatedAppleLaunchService = CredentialAccessPolicy.isValidatedAppleLaunchService(
            signingID: parentIdentity?.bundleID,
            isValidatedAppleCode: parentIdentity.map {
                $0.signing == .applePlatform || $0.signing == .appleSigned
            } ?? false
        )
        let chainKey = credentialChainKey(attribution: attribution, actorPID: actorPID)
        credentialObservationGate.setChainKey(chainKey, ticket: observationTicket)
        let hasRecentKeychainCommand = credentialReportLock.withLock { () -> Bool in
            let now = Date()
            recentKeychainCommands = recentKeychainCommands.filter {
                now.timeIntervalSince($0.value.armedAt) <= 600
            }
            return recentKeychainCommands[chainKey]?.matchesFollowUp(
                chainKey: chainKey,
                processPID: processIdentity.pid,
                processPIDVersion: processIdentity.pidVersion,
                at: now
            ) ?? false
        }
        let signingFinding: CredentialAccessPolicy.Finding?
        if store == .sshPrivateKey, let sshReadOwner {
            let actor = processTree?.attackChain(pid: actorPID).last
            let matchingActor = actor?.pid == actorPID && actor?.ppid == parentPID &&
                actor?.pidVersion == processIdentity.pidVersion && processIdentity.pidVersion != 0 &&
                actor?.exitTime == nil && actor?.path == actorPath && actor?.codeHash == observationTicket.key.actorHash
            let args = sshArguments ?? (matchingActor ? actor?.args ?? [] : [])
            let appleActor = actorIdentity.isPlatformBinary && actorIdentity.isValidIdentitySignature
            let gitImage = SecCodeResponsibleProcessIdentityResolver.shared.capturedImage(
                pid: parentPID, audit: observationTicket.key.parentAudit)
            let appleGit = gitImage.map { image in
                image.signingID == "com.apple.git" && image.flags & ExecutionTrustPolicy.csValid != 0
                    && image.flags & ExecutionTrustPolicy.csAdhoc == 0
                    && (image.platform || DeveloperIDTrustValidator.shared.isAppleImage(path: image.path, expectedHash: image.hash))
            } ?? false
            signingFinding = CredentialAccessPolicy.sshAddFinding(
                arguments: args, keyPath: path, actorUID: sshReadOwner.actor,
                fileUID: sshReadOwner.file,
                actorIsAppleSSHAdd: appleActor && actorIdentity.signingID == "com.apple.ssh-add"
            ) ?? CredentialAccessPolicy.gitSSHSigningFinding(
                arguments: args, keyPath: path,
                actorUID: sshReadOwner.actor, fileUID: sshReadOwner.file,
                actorIsAppleKeygen: appleActor && actorIdentity.signingID == "com.apple.ssh-keygen",
                parentIsAppleGit: appleGit
            ) ?? CredentialAccessPolicy.gitSSHTransportFinding(
                arguments: args, keyPath: path,
                actorUID: sshReadOwner.actor, fileUID: sshReadOwner.file,
                actorIsAppleSSH: appleActor && actorIdentity.signingID == "com.apple.ssh",
                parentIsAppleGit: appleGit
            )
        } else {
            signingFinding = nil
        }
        let finding = signingFinding ?? CredentialAccessPolicy.findingForOpen(
            path: path,
            responsibleIdentity: attribution?.app.map(Self.credentialIdentity),
            actorIdentity: Self.credentialIdentity(actorIdentity),
            actorIdentityValidated: actorIdentity.isValidIdentitySignature,
            actorIsValidatedApplePlatform: actorIdentity.isPlatformBinary
                && actorIdentity.isValidIdentitySignature,
            actorIsOwnResponsibleProcess: responsiblePID == actorPID,
            actorParentIsLaunchd: parentPID == 1,
            actorParentIsValidatedAppleLaunchService: parentIsValidatedAppleLaunchService,
            actorIsInterpreter: Self.isInterpreter(actorPath),
            hasRecentKeychainCommand: store == .keychain && hasRecentKeychainCommand
        )

        if store == .keychain, finding?.reason == "keychain_command_correlation" {
            keychainTransferFallback.cancel(process: processIdentity, sourcePath: path)
        }
        guard let finding else { return }
        if store == .keychain, finding.reason == "credential_store_access" {
            delayedReview = true
            scheduleCredentialReview(ticket: observationTicket, process: processIdentity, path: path) { [weak self] in
                self?.reportCredentialOpenFinding(finding, path: path, actorPath: actorPath,
                    actorPID: actorPID, parentPID: parentPID, attribution: attribution,
                    actorIdentity: actorIdentity, processIdentity: processIdentity, observationKey: observationTicket.key,
                    readOnlyOpen: sshReadOwner != nil)
            }
            return
        }
        reportCredentialOpenFinding(
            finding,
            path: path,
            actorPath: actorPath,
            actorPID: actorPID,
            parentPID: parentPID,
            attribution: attribution,
            actorIdentity: actorIdentity, processIdentity: processIdentity, observationKey: observationTicket.key,
            readOnlyOpen: sshReadOwner != nil
        )
    }

    /// One delayed review per admitted target, not one timer per read. Later
    /// reads refresh correlation without retaining additional closures.
    private func scheduleCredentialReview(ticket: CredentialObservationGate.Ticket,
        process: ProcessInstanceIdentity, path: String, report: @escaping () -> Void) {
        guard let pending = keychainTransferFallback.latestRead(process: process, sourcePath: path) else {
            credentialObservationGate.finish(ticket); return
        }
        let delay = max(0.1, keychainTransferFallback.window - Date().timeIntervalSince(pending.recordedAt) + 0.1)
        dispatchQueue.asyncAfter(deadline: .now() + delay) { [weak self] in
            guard let self else { return }
            guard let current = self.keychainTransferFallback.latestRead(process: process, sourcePath: path) else {
                self.credentialObservationGate.finish(ticket); return
            }
            if Date().timeIntervalSince(current.recordedAt) < self.keychainTransferFallback.window {
                self.scheduleCredentialReview(ticket: ticket, process: process, path: path, report: report)
                return
            }
            if self.keychainTransferFallback.cancelIfMatching(process: process, pending: current) { report() }
            self.credentialObservationGate.finish(ticket)
        }
    }

    private func reportCredentialOpenFinding(
        _ finding: CredentialAccessPolicy.Finding,
        path: String,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        attribution: ResponsibleAppAttribution?,
        actorIdentity: TamperActorIdentity,
        processIdentity: ProcessInstanceIdentity,
        observationKey: CredentialObservationGate.Key,
        readOnlyOpen: Bool
    ) {

        // High-volume stores may be opened repeatedly. Coalesce at the sensor
        // boundary as well as in Core so a noisy reader cannot flood delivery.
        let key = CredentialFindingReportKey(observation: observationKey, reason: finding.reason)
        let now = Date()
        let shouldReport = credentialReportLock.withLock { () -> Bool in
            if let previous = lastCredentialReport[key],
               now.timeIntervalSince(previous) < Self.credentialReportWindow {
                return false
            }
            lastCredentialReport[key] = now
            if lastCredentialReport.count > 1_024 {
                let cutoff = now.addingTimeInterval(-Self.credentialReportWindow)
                lastCredentialReport = lastCredentialReport.filter { $0.value >= cutoff }
                if lastCredentialReport.count > 1_024,
                   let oldest = lastCredentialReport.min(by: { $0.value < $1.value })?.key {
                    lastCredentialReport.removeValue(forKey: oldest)
                }
            }
            return true
        }
        guard shouldReport else { return }
        EndpointSecurityClient.healthMetrics.recordCredentialOpenFinding()

        var metadata = [
            "reason": finding.reason,
            "rule": finding.reason,
            "ruleTier": finding.tier,
            "detectionKind": "credential-access",
            "signalSeverity": finding.severity,
            "credentialStore": finding.store.rawValue,
            // Read/write intent was captured from AUTH_OPEN flags, not inferred
            // from a process name or notification preference. No verdict change.
            "credentialOperation": readOnlyOpen ? "read" : "write-capable-open",
            "deliveryLevel": finding.tier == "observed" ? "silent" : "inform"
        ]
        if let attribution {
            metadata.merge(attribution.metadata) { current, _ in current }
        }
        reportThreat(ESEvent(
            eventType: .authOpen,
            processPath: actorPath,
            pid: actorPID,
            parentPid: parentPID,
            filePath: path,
            decision: .allow,
            threat: ESEvent.ThreatContext(
                threatName: finding.title,
                threatFamily: "credential-access",
                isCodeSigned: actorIdentity.isValidIdentitySignature,
                teamID: actorIdentity.teamID,
                signingID: actorIdentity.signingID,
                metadata: metadata
            )
        ), actorInstance: processIdentity)
    }

    private func verifyPotentialKeychainTransferOnClose(
        destinationPath: String,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        responsiblePID: Int32?,
        processIdentity: ProcessInstanceIdentity,
        actorIdentity: TamperActorIdentity
    ) {
        guard let pending = keychainTransferFallback.pendingReadForExternalClose(
            destinationPath: destinationPath,
            process: processIdentity,
            at: Date()
        ) else { return }
        guard let sourceSize = fileSize(at: pending.sourcePath),
              let destinationSize = fileSize(at: destinationPath),
              let sourcePrefix = boundedFileSample(at: pending.sourcePath, maximumBytes: 65_536),
              let destinationPrefix = boundedFileSample(at: destinationPath, maximumBytes: 65_536),
              KeychainTransferContentPolicy.isVerifiedTransfer(
                  sourcePrefix: sourcePrefix,
                  sourceSize: sourceSize,
                  destinationPrefix: destinationPrefix,
                  destinationSize: destinationSize
              )
        else { return }
        reportKeychainTransfer(
            sourcePath: pending.sourcePath,
            destinationPath: destinationPath,
            actorPath: actorPath,
            actorPID: actorPID,
            parentPID: parentPID,
            responsiblePID: responsiblePID,
            processIdentity: processIdentity,
            actorIdentity: actorIdentity,
            operation: "verified-close"
        )
    }

    private func reportKeychainTransfer(
        sourcePath: String,
        destinationPath: String,
        actorPath: String,
        actorPID: Int32,
        parentPID: Int32,
        responsiblePID: Int32?,
        processIdentity: ProcessInstanceIdentity,
        actorIdentity: TamperActorIdentity,
        operation: String
    ) {
        keychainTransferFallback.cancel(process: processIdentity)
        guard CredentialAccessPolicy.shouldReportKeychainTransfer(
            sourcePath: sourcePath,
            destinationPath: destinationPath,
            actorIsValidatedApplePlatform: actorIdentity.isPlatformBinary
                && actorIdentity.isValidIdentitySignature,
            actorParentIsLaunchd: parentPID == 1
        ) else { return }
        let attribution = processTree?.responsibleApp(
            actorPID: actorPID,
            responsiblePID: responsiblePID,
            resolver: SecCodeResponsibleProcessIdentityResolver.shared
        )
        let chainKey = credentialChainKey(attribution: attribution, actorPID: actorPID)
        let correlated = credentialReportLock.withLock { () -> Bool in
            let now = Date()
            recentKeychainCommands = recentKeychainCommands.filter {
                now.timeIntervalSince($0.value.armedAt) <= 600
            }
            return recentKeychainCommands[chainKey]?.matchesFollowUp(
                chainKey: chainKey,
                processPID: processIdentity.pid,
                processPIDVersion: processIdentity.pidVersion,
                at: now
            ) ?? false
        }
        let finding = correlated
            ? CredentialAccessPolicy.findingForKeychainCorrelation()
            : CredentialAccessPolicy.findingForKeychainTransfer()
        var metadata = [
            "reason": finding.reason,
            "rule": finding.reason,
            "ruleTier": finding.tier,
            "detectionKind": "credential-access",
            "signalSeverity": finding.severity,
            "credentialStore": finding.store.rawValue,
            "credentialOperation": operation,
            "credentialSource": sourcePath,
            "credentialDestination": destinationPath,
            "deliveryLevel": "interrupt"
        ]
        if let attribution {
            metadata.merge(attribution.metadata) { current, _ in current }
        }
        reportThreat(ESEvent(
            eventType: .authOpen,
            processPath: actorPath,
            pid: actorPID,
            parentPid: parentPID,
            filePath: sourcePath,
            decision: .allow,
            threat: .init(
                threatName: finding.title,
                threatFamily: "credential-access",
                metadata: metadata
            )
        ), actorInstance: processIdentity)
    }

    private func credentialChainKey(
        attribution: ResponsibleAppAttribution?,
        actorPID: Int32
    ) -> String {
        if let app = attribution?.app, let bundleID = app.bundleID {
            // The actor is the final hop (for example osascript, security or
            // codesign). Excluding that leaf lets a prompt and the subsequent
            // keychain read correlate within the same responsible app chain.
            let responsibleChain = attribution?.chain.dropLast().joined(separator: ">") ?? ""
            return "\(app.teamID ?? "")|\(bundleID)|\(responsibleChain)"
        }
        return "pid:\(actorPID)"
    }

    private static func isInterpreter(_ path: String) -> Bool {
        let name = ESCallbackPath.basename(path).lowercased()
        return ["sh", "bash", "zsh", "ksh", "fish", "python", "python3", "node", "perl", "ruby", "osascript"].contains(name)
    }

    private static func credentialIdentity(
        _ identity: ResponsibleAppIdentity
    ) -> CredentialAccessPolicy.ValidatedIdentity {
        CredentialAccessPolicy.ValidatedIdentity(
            bundleID: identity.bundleID,
            teamID: identity.signing == .appleSigned ? "APPLE" : identity.teamID,
            signingValidated: identity.signing == .signed
                || identity.signing == .appleSigned
                || identity.signing == .applePlatform,
            isApplePlatform: identity.signing == .applePlatform
        )
    }

    private static func credentialIdentity(
        _ identity: TamperActorIdentity
    ) -> CredentialAccessPolicy.ValidatedIdentity {
        CredentialAccessPolicy.ValidatedIdentity(
            bundleID: identity.signingID,
            teamID: identity.teamID,
            signingValidated: identity.isValidIdentitySignature,
            isApplePlatform: identity.isPlatformBinary
        )
    }

    // MARK: - Private Helpers

    private func reportIntegrityViolation(
        at path: String,
        eventDrivenShellProfile: Bool = false,
        actorPID: Int32? = nil,
        responsiblePID: Int32? = nil,
        actorPath: String? = nil
    ) {
        guard let monitor = fileIntegrityMonitor else {
            Self.logger.error("FIM reportIntegrityViolation stopped: monitor unavailable")
            return
        }
        guard eventDrivenShellProfile || monitor.shouldCheck(path) else { return }
        if eventDrivenShellProfile {
            Self.logger.info("FIM shell-profile check path=\(path, privacy: .public)")
        }
        let violation = eventDrivenShellProfile
            ? monitor.recordShellProfileEvent(path: path)
            : monitor.check(path: path)
        guard let violation else {
            Self.logger.info(
                "FIM reportIntegrityViolation stopped: no violation path=\(path, privacy: .private)"
            )
            return
        }
        let attribution = actorPID.flatMap {
            processTree?.responsibleApp(
                actorPID: $0,
                responsiblePID: responsiblePID,
                resolver: SecCodeResponsibleProcessIdentityResolver.shared
            ).metadata
        }
        let writer = actorPID.flatMap { processTree?.attackChain(pid: $0).last }
        var metadata = violation.metadata ?? [:]
        if let attribution {
            metadata.merge(attribution) { _, attributedValue in attributedValue }
        }
        if let writerPath = actorPath ?? writer?.path {
            metadata["fimWriterName"] = ESCallbackPath.basename(writerPath)
            metadata["fimWriterPath"] = writerPath
        }
        if Self.isShellProfile(path) {
            let suspicious = Self.shellProfileHasExecutionContent(path)
            metadata["reason"] = "shell_profile_modification"
            metadata["rule"] = "shell_profile_modification"
            metadata["ruleTier"] = suspicious ? "protected" : "review"
            metadata["signalSeverity"] = suspicious ? "high" : "medium"
        } else if violation.violationType == .deleted {
            metadata["reason"] = "file_integrity_deleted"
            metadata["rule"] = "file_integrity_deleted"
            metadata["ruleTier"] = "review"
            metadata["signalSeverity"] = "medium"
        }
        let attributed = IntegrityViolation(
            id: violation.id,
            path: violation.path,
            violationType: violation.violationType,
            expectedHash: violation.expectedHash,
            actualHash: violation.actualHash,
            timestamp: violation.timestamp,
            metadata: metadata
        )
        guard let data = try? encoder.encode(attributed) else { return }
        Self.logger.info(
            "FIM reportIntegrityViolation delivering to app path=\(path, privacy: .private) id=\(attributed.id.uuidString, privacy: .public)"
        )
        xpcServer?.sendIntegrityViolationToApp(data)
    }

    private static func isShellProfile(_ path: String) -> Bool {
        let name = ESCallbackPath.basename(path).lowercased()
        return [".zshrc", ".zprofile", ".zshenv", ".bash_profile", ".bashrc", ".profile",
                "zshrc", "zprofile", "zshenv", "bashrc", "profile"].contains(name)
            || name.hasPrefix("zshrc_")
    }

    private static func quarantinedExecutionCandidate(
        executablePath: String,
        arguments: [String],
        executableHasTrustedSigner: Bool,
        executableCodeHash: Data
    ) -> String? {
        if !executableHasTrustedSigner, hasQuarantineOrigin(at: executablePath),
           !(DeveloperIDTrustValidator.shared.isValidatedDistribution(path: executablePath)
             && DeveloperIDTrustValidator.shared.cachedValidation(cdhash: executableCodeHash) == true) {
            return executablePath
        }
        guard let candidate = ExecutionTrustPolicy.scriptOperand(
            executablePath: executablePath, arguments: arguments
        ) else { return nil }
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: candidate, isDirectory: &isDirectory),
              !isDirectory.boolValue,
              hasQuarantineOrigin(at: candidate),
              !DeveloperIDTrustValidator.shared.isValidated(path: candidate)
        else { return nil }
        return candidate
    }

    private static func shellProfileHasExecutionContent(_ path: String) -> Bool {
        guard let data = FileManager.default.contents(atPath: path),
              let text = String(data: data.prefix(256 * 1_024), encoding: .utf8)?.lowercased()
        else { return false }
        let downloads = text.contains("http://") || text.contains("https://")
        let execution = text.contains("| sh") || text.contains("| bash")
            || text.contains("| zsh") || text.contains("eval ") || text.contains("source ")
            || text.contains("chmod +x")
        return downloads || execution
    }

    /// Reports scanner evidence and applies the current file-remediation policy.
    /// Must run on `dispatchQueue`.
    private func reportDetectedThreat(
        _ result: FileScanner.ScanResult,
        processPath: String,
        pid: Int32,
        parentPid: Int32,
        filePath: String,
        processIdentity: ProcessInstanceIdentity?,
        actorAuditToken: audit_token_t,
        terminateProcess: Bool,
        allowAutomaticResponse: Bool = true
    ) {
        let metadata: [String: String]? = result.isTestIndicator
            ? [
                "reason": "nick_test_indicator",
                "rule": result.indicatorIdentifier ?? "NICK_CANARY_FILE",
                "ruleTier": "inform",
                "category": "test",
                "indicatorID": result.indicatorIdentifier ?? "NICK_CANARY_FILE",
            ]
            : nil
        let threat = ESEvent(
            eventType: .notifyWrite,
            processPath: processPath,
            pid: pid,
            parentPid: parentPid,
            filePath: filePath,
            decision: .notApplicable,
            threat: ESEvent.ThreatContext(
                sha256: result.hash,
                threatName: result.threatName,
                threatFamily: result.threatFamily,
                metadata: metadata
            )
        )
        reportThreat(threat, actorInstance: processIdentity)
        guard allowAutomaticResponse else { return }
        if terminateProcess { processTree?.markAsThreat(pid: pid) }

        // Exact curated hashes and signed high-confidence rules enabled by Strict Mode
        // are eligible for file remediation. Other pattern findings remain reviewable.
        guard fileScanner?.allowsAutomaticRemediation(of: result) == true,
              let engine = remediationEngine else { return }
        let report = engine.remediate(
            threatPath: filePath,
            hash: result.hash,
            threatName: result.threatName ?? "Unknown",
            processPath: processPath,
            pid: pid,
            processIdentity: processIdentity,
            actorAuditToken: actorAuditToken,
            terminateProcess: terminateProcess,
            sourceEventID: threat.id
        )
        if let data = try? JSONEncoder().encode(report) {
            xpcServer?.sendRemediationToApp(data)
        }
    }

    /// Reports a ransomware alert and, when the evidence allows it, stops the
    /// writer. Must run on `dispatchQueue`.
    private func reportRansomware(
        _ alert: RansomwareDetector.RansomwareAlert,
        pid: Int32,
        parentPid: Int32,
        processPath: String,
        filePath: String,
        processIdentity: ProcessInstanceIdentity?,
        actorAuditToken: audit_token_t,
        responsiblePID: Int32? = nil,
        actorIsPlatformBinary: Bool = false,
        teamID: String? = nil,
        signingID: String? = nil,
        burstKey: String? = nil,
        renameSourcePath: String? = nil
    ) {
        // One burst produces an event for every file it touches. Report a
        // process once per minute unless the evidence escalates to a block.
        let isBlock = alert.recommendation == .block
        let developerIDValidated = DeveloperIDTrustValidator.shared.isValidated(path: processPath)
        let repositoryRoot = Self.approvedDevelopmentRepositoryRoot(
            containing: filePath,
            approvedRoots: xpcServer?.approvedDevelopmentRoots() ?? []
        )
        let developmentBuild = DevelopmentBuildRansomwarePolicy.isAlertOnly(
            processPath: processPath,
            destination: filePath,
            repositoryRoot: repositoryRoot,
            actorValidated: actorIsPlatformBinary || developerIDValidated
        )
        let shouldTerminate = RansomwareTerminationPolicy.shouldTerminate(
            isBlockRecommendation: isBlock,
            developerIDValidated: developerIDValidated,
            isApprovedDevelopmentBuild: developmentBuild
        )
        let permitsContainment = shouldTerminate && fileScanner?.allowsAnyBlocking == true
        let now = Date()
        let key = burstKey ?? "pid:\(pid)"
        let count = alert.renameBurst?.fileCount ?? 1
        if let previous = lastRansomwareReport[key], now.timeIntervalSince(previous.date) < 60 {
            let sameWriter = previous.writer == processIdentity
            if sameWriter && previous.response == .signalSent { return }
            // Allow escalation and containment of a new writer in the same burst.
            if count < previous.count + 10,
               !permitsContainment || (sameWriter && previous.response != .observed) { return }
        }

        Self.logger.warning(
            "Ransomware signal pid=\(pid) confidence=\(alert.confidence, format: .fixed(precision: 2)) terminate=\(shouldTerminate)"
        )
        var ransomwareMetadata: [String: String] = [
            "reason": alert.renameBurst == nil ? "ransomware_behavior" : "mass_file_rename",
            "rule": alert.renameBurst == nil ? "ransomware_behavior" : "mass_file_rename",
            "ruleTier": "protected",
            "signalSeverity": alert.confidence >= 0.8 ? "critical" : "high",
            "detectionKind": "ransomware-behavior",
            "actorValidation": actorIsPlatformBinary ? "apple-platform" : (developerIDValidated ? "developer-id" : "unvalidated"),
            "renameDestination": filePath,
            "indicators": alert.indicators.joined(separator: "; ")
        ]
        if let attribution = processTree?.responsibleApp(
            actorPID: pid,
            responsiblePID: responsiblePID,
            resolver: SecCodeResponsibleProcessIdentityResolver.shared
        ) {
            ransomwareMetadata.merge(attribution.metadata) { current, _ in current }
        }
        if let renameSourcePath { ransomwareMetadata["renameSource"] = renameSourcePath }
        if developmentBuild { ransomwareMetadata["developmentContext"] = "repository-build" }
        if let burst = alert.renameBurst {
            ransomwareMetadata["renameExtension"] = burst.newExtension
            ransomwareMetadata["renameFileCount"] = String(burst.fileCount)
            ransomwareMetadata["renameDirectoryCount"] = String(burst.directoryCount)
            ransomwareMetadata["renameWindowSeconds"] = String(burst.windowSeconds)
        }
        ransomwareMetadata["response"] = permitsContainment ? "termination-requested" : "alert-only"
        let ransomwareEvent = ESEvent(
            eventType: .notifyWrite,
            processPath: processPath,
            pid: pid,
            parentPid: parentPid,
            filePath: filePath,
            decision: .notApplicable,
            threat: ESEvent.ThreatContext(
                threatName: alert.renameBurst == nil
                    ? "Possible ransomware behavior"
                    : "Rapid file-renaming behavior",
                threatFamily: "ransomware-behavior",
                isCodeSigned: developerIDValidated,
                teamID: developerIDValidated ? teamID : nil,
                signingID: developerIDValidated ? signingID : nil,
                metadata: ransomwareMetadata
            )
        )
        let outcome = RemediationReport.respondToBehavior(
            ransomwareEvent, expectedWriter: processIdentity, requested: permitsContainment,
            recordDetection: { self.reportThreat($0, actorInstance: processIdentity) },
            blockingEnabled: { self.fileScanner?.allowsAnyBlocking == true },
            signalWriter: { pid, identity in
                RansomwareTerminationPolicy.containWriter(pid: pid, expected: identity, auditToken: actorAuditToken)
            }
        )
        lastRansomwareReport[key] = (now, processIdentity, outcome.response, count)
        if lastRansomwareReport.count > 256 {
            lastRansomwareReport = lastRansomwareReport.filter { now.timeIntervalSince($0.value.date) < 60 }
        }
        if let report = outcome.report, let data = try? encoder.encode(report) {
            xpcServer?.sendRemediationToApp(data)
        }
    }

    /// Returns a repository boundary for developer build output. This is used
    /// only to prevent heuristic process termination; the protected alert is
    /// still emitted and cannot be suppressed.
    private static func approvedDevelopmentRepositoryRoot(
        containing path: String,
        approvedRoots: Set<String>
    ) -> String? {
        guard path.contains("/.build/") || path.contains("/CMakeFiles/")
                || path.contains("/DerivedData/") || path.contains("/Build/Products/") else {
            return nil
        }
        let destination = URL(fileURLWithPath: path).standardizedFileURL.path
        for rawRoot in approvedRoots {
            let root = URL(fileURLWithPath: rawRoot).standardizedFileURL
            let rootPath = root.path
            guard destination == rootPath || destination.hasPrefix(rootPath + "/") else { continue }
            if FileManager.default.fileExists(atPath: root.appendingPathComponent(".git").path) {
                return rootPath
            }
        }
        return nil
    }

    private static func hasQuarantineOrigin(at path: String) -> Bool {
        path.withCString { filePath in
            "com.apple.quarantine".withCString { attribute in
                getxattr(filePath, attribute, nil, 0, 0, 0) >= 0
            }
        }
    }

    /// Encodes and pushes an `ESEvent` to the container app via XPC.
    /// Called from the ES callback queue; encoding is fast (small struct).
    private func pushEvent(_ observedEvent: ESEvent, actorInstance: ProcessInstanceIdentity? = nil) {
        dispatchQueue.async { [weak self] in
            var event = observedEvent
            event.actorInstance = actorInstance
            guard let self, let data = try? self.encoder.encode(event) else { return }
            self.xpcServer?.sendEventToApp(data)
        }
    }

    // AUTH has already been answered. Never wait on the ES reader.
    private func reportCredentialDenial(_ observedEvent: ESEvent, actorInstance: ProcessInstanceIdentity) {
        dispatchPrecondition(condition: .onQueue(dispatchQueue))
        var event = observedEvent
        event.actorInstance = actorInstance
        guard let data = try? encoder.encode(event), let server = xpcServer else { return }
        guard let path = event.filePath else {
            server.sendThreatToApp(data)
            return
        }
        let key = CredentialDenialBatch.Key(actor: actorInstance, path: path)
        if credentialDenials.receive(data, key: key, persist: server.sendCredentialDenialsToApp) {
            dispatchQueue.asyncAfter(deadline: .now() + .milliseconds(10)) {
                self.credentialDenials.endWindow(persist: server.sendCredentialDenialsToApp)
            }
        }
    }

    /// Sends detector-confirmed evidence only through the acknowledged threat
    /// channel. Sending the same event through `reportEvent` first allowed a
    /// notification to race ahead of durable incident persistence and also
    /// made one detection appear twice in the app.
    private func reportThreat(_ observedEvent: ESEvent, actorInstance: ProcessInstanceIdentity? = nil) {
        var event = observedEvent
        event.actorInstance = actorInstance
        guard let data = try? encoder.encode(event) else { return }
        xpcServer?.sendThreatToApp(data)
    }

    /// Limits real-time deep scanning to files that can reasonably carry
    /// executable or document-borne payloads. Databases, journals, logs,
    /// caches, media and other high-churn data are left to manual/deep scans.
    private func shouldDeepScanModifiedFile(at path: String, size: Int64?) -> Bool {
        let ext = (ESCallbackPath.basename(path) as NSString).pathExtension.lowercased()
        let candidateExtensions: Set<String> = [
            "app", "applescript", "bin", "bundle", "command", "dylib", "exe", "framework",
            "jar", "js", "macho", "mpkg", "pkg", "plugin", "py", "scpt", "sh", "tool", "zsh",
            "dmg", "iso", "rar", "tar", "zip", "7z",
            "doc", "docm", "docx", "pdf", "ppt", "pptm", "pptx",
            "rtf", "xls", "xlsm", "xlsx"
        ]

        // Do not ask FileManager whether every modified path is executable.
        // NOTIFY_CLOSE is system-wide and includes databases, File Provider
        // items, pseudo-volumes, and other high-churn files. The executable
        // lookup performs Carbon FileID resolution on those paths, producing
        // a large error stream and sustained CPU usage.
        //
        // Extensionless files are the exception in staging/persistence
        // locations: droppers write raw Mach-O and scripts there and may never
        // exec them directly (launchd does). Read only a 16-byte header.
        if ext.isEmpty {
            guard ExecutionTrustPolicy.isHighRiskLocation(path),
                  !path.contains("/Library/Caches/") else { return false }
            let kind = ScanCandidatePolicy.kind(atPath: path)
            guard ScanCandidatePolicy.isExecutableContent(kind) else { return false }
        } else if !candidateExtensions.contains(ext) {
            return false
        }

        guard let size else { return false }
        return size > 0 && size <= EmailAttachmentPolicy.liveSizeLimit
    }

    private func boundedFileSample(at path: String, maximumBytes: Int) -> Data? {
        RegularFilePrefixReader.read(path: path, maximumBytes: maximumBytes)
    }

    private func fileSize(at path: String) -> UInt64? {
        // Foundation attributes may enter Carbon volume-resolution IPC. This
        // worker only needs item size. lstat also avoids following a symlink
        // into a different volume while examining a close destination.
        var info = stat()
        guard path.withCString({ Darwin.lstat($0, &info) }) == 0, info.st_size >= 0 else { return nil }
        return UInt64(info.st_size)
    }

    private func isTrustedPlatformActor(_ path: String) -> Bool {
        path.hasPrefix("/System/Library/") ||
            path.hasPrefix("/usr/libexec/") ||
            path.hasPrefix("/System/Applications/")
    }

    /// Build products written by Apple's toolchain skip heuristic scanning.
    /// The actor must carry Apple's kernel-established platform identity inside
    /// a toolchain location. A self-signed binary with a copied Team ID or tool
    /// name cannot qualify.
    private func isTrustedDeveloperBuild(
        actorPath: String,
        actorIsPlatformBinary: Bool,
        filePath: String
    ) -> Bool {
        guard actorIsPlatformBinary else { return false }
        let actor = ESCallbackPath.basename(actorPath).lowercased()
        let trustedActors: Set<String> = [
            "xcode", "xcbuild", "xcodebuild", "swbbuildservice",
            "swift", "swiftc", "swift-frontend", "clang", "clang++", "ld"
        ]
        // Any Xcode bundle name (Xcode.app, Xcode-beta.app, Xcode_26.app).
        let isXcodeBundle = actorPath.range(of: #"/Xcode[^/]*\.app/Contents/"#, options: .regularExpression) != nil
        let isToolchainLocation =
            isXcodeBundle ||
            actorPath.hasPrefix("/Library/Developer/CommandLineTools/") ||
            actorPath.hasPrefix("/usr/bin/")
        guard isToolchainLocation,
              actorPath.contains("/Xcode") || trustedActors.contains(actor) else { return false }

        return filePath.contains("/Library/Developer/Xcode/DerivedData/") ||
            filePath.contains("/.build/") ||
            filePath.contains("/Build/Products/") ||
            filePath.contains("/Developer/Xcode/UserData/Previews/")
    }

    private func rememberAttributionImage(_ process: es_process_t) {
        var audit = process.audit_token
        var hash = process.cdhash
        SecCodeResponsibleProcessIdentityResolver.shared.remember(.init(
            process: ProcessInstanceIdentity(pid: audit_token_to_pid(audit),
                startSeconds: UInt64(process.start_time.tv_sec), startMicroseconds: UInt64(process.start_time.tv_usec),
                pidVersion: Int32(audit_token_to_pidversion(audit))),
            audit: withUnsafeBytes(of: &audit) { Data($0) }, hash: withUnsafeBytes(of: &hash) { Data($0) },
            path: esString(process.executable.pointee.path), teamID: esOptionalString(process.team_id),
            signingID: esOptionalString(process.signing_id), flags: process.codesigning_flags,
            platform: process.is_platform_binary))
    }

    private func actorHasTrustedSigner(_ process: es_process_t) -> Bool {
        ExecutionTrustPolicy.hasTrustedSigner(
            codesigningFlags: process.codesigning_flags,
            isPlatformBinary: process.is_platform_binary,
            teamID: esOptionalString(process.team_id)
        )
    }

    private func validatedNickTamperActor(
        auditToken: audit_token_t,
        identity: TamperActorIdentity
    ) -> Bool {
        // auditToken is retained in the signature for call-site clarity. ES
        // already supplied the identity fields from the kernel; invoking
        // Security.framework here can block an outstanding AUTH response.
        _ = auditToken
        return identity.isValidIdentitySignature
            && identity.teamID == TamperProtectionPolicy.nickTeamID
            && identity.signingID.map(TamperProtectionPolicy.nickMaintenanceSigningIDs.contains) == true
    }

    private func leasedUpdateAuthorization(
        targetPath: String,
        sourcePath: String? = nil,
        operation: NickUpdateLeaseOperation,
        process: es_process_t,
        processPath: String,
        identity: TamperActorIdentity
    ) -> Bool {
        updateLeaseManager?.authorizes(
            targetPath: targetPath,
            sourcePath: sourcePath,
            operation: operation,
            actorPath: processPath,
            identity: identity,
            nickUpdateIdentityValidated: identity.isValidIdentitySignature
                && identity.teamID == TamperProtectionPolicy.nickTeamID
                && identity.signingID.map(TamperProtectionPolicy.nickLeasedUpdateSigningIDs.contains) == true
        ) ?? false
    }

    /// Derives the Finder Trash owner only from kernel-authored event values.
    /// Console-user APIs can block and therefore cannot run before an AUTH reply.
    private func callbackSafeConsoleUser(
        destinationPath: String,
        process: es_process_t
    ) -> TamperConsoleUser? {
        let parts = destinationPath.split(separator: "/", omittingEmptySubsequences: true)
        guard parts.count >= 3, parts[0] == "Users", parts[2] == ".Trash" else { return nil }
        return TamperConsoleUser(
            uid: audit_token_to_euid(process.audit_token),
            homeDirectory: "/Users/\(parts[1])"
        )
    }

    private func handleProtectedWriteAuthorization(
        message: UnsafePointer<es_message_t>,
        targetPath: String,
        process: es_process_t,
        processPath: String,
        pid: Int32,
        identity: TamperActorIdentity,
        operation: TamperProtectedOperation
    ) {
        guard tamperProtection?.protects(path: targetPath) == true else {
            esClient?.respond(to: message, allow: true)
            return
        }
        let ordinarilyBlocked = tamperProtection?.shouldBlockWrite(
            targetPath: targetPath,
            identity: identity,
            nickIdentityValidated: validatedNickTamperActor(
                auditToken: process.audit_token,
                identity: identity
            )
        ) ?? false
        let leaseAllowed = leasedUpdateAuthorization(
            targetPath: targetPath,
            operation: .write,
            process: process,
            processPath: processPath,
            identity: identity
        )
        let blocked = ordinarilyBlocked && !leaseAllowed
        esClient?.respond(to: message, allow: !blocked)
        dispatchQueue.async { [weak self] in
            self?.tamperProtection?.handleWriteEvent(
                targetPath: targetPath,
                actorPath: processPath,
                actorPid: pid,
                identity: identity,
                blocked: blocked,
                operation: operation
            )
        }
    }

    /// Safely converts an `es_string_token_t` to a Swift `String`.
    /// Uses the token length; ES does not guarantee NUL termination.
    private func esString(_ token: es_string_token_t) -> String {
        esOptionalString(token) ?? "<unknown>"
    }

    private func normalizedBTMItemPath(_ value: String) -> String {
        guard let url = URL(string: value), url.isFileURL else { return value }
        return url.path
    }

    private func normalizedBTMAppName(_ value: String) -> String {
        let path: String
        if let url = URL(string: value), url.isFileURL {
            path = url.path
        } else {
            path = value
        }
        let component = ESCallbackPath.basename(path)
        return component.hasSuffix(".app") ? String(component.dropLast(4)) : component
    }

    private func esOptionalString(_ token: es_string_token_t) -> String? {
        guard let ptr = token.data, token.length > 0 else { return nil }
        return String(decoding: UnsafeRawBufferPointer(start: ptr, count: token.length), as: UTF8.self)
    }
}
