// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import NetworkExtension
import os
import Security

// MARK: - FilterDataProvider

/// `NEFilterDataProvider` subclass that evaluates outbound network flows
/// against multiple detection layers:
///
/// 1. **Blocklist** (`NetworkBlocklist`) — known malware C2 domains and IPs,
///    reported for review without interrupting connectivity.
/// 2. **Suspicious port check** — allow-list of well-known safe ports; flag unknown.
/// 3. **ScamGuardian** — phishing / typosquat heuristics.
/// 4. **ConnectionTracker** — per-app connection-rate anomaly detection.
///
/// In Nick 4.0.1, all findings are debounced and recorded for review without
/// interrupting connectivity. The provider does not return a drop verdict.
final class FilterDataProvider: NEFilterDataProvider {

    // MARK: - Private Properties

    private let blocklist      = NetworkBlocklist.shared
    private let tracker        = ConnectionTracker()
    private let scamGuardian   = ScamGuardian()
    private let eventStore     = NetworkBlockEventStore()
    /// Flow verdicts must never wait for filesystem persistence. The serial
    /// writer preserves event ordering without blocking NetworkExtension's
    /// connection-handling thread.
    private let eventWriteQueue = DispatchQueue(
        label: "com.ehsanazish.nick.network-event-writer",
        qos: .utility
    )
    private let observationThrottle = NetworkObservationThrottle()
    private var healthTimer: DispatchSourceTimer?
    /// Resolving a source audit token through Security.framework is relatively
    /// expensive and can emit trust errors for unsigned/system-generated flows.
    /// Audit tokens are stable for a process lifetime, so cache positive and
    /// negative lookups instead of repeating them for every socket.
    private let signingIdentifierCache: NSCache<NSData, NSString> = {
        let cache = NSCache<NSData, NSString>()
        cache.countLimit = 512
        return cache
    }()
    private let unknownSigningIdentifier = NSString(string: "\u{0}")

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickNetFilter",
        category:  "FilterDataProvider"
    )

    /// Well-known ports that are considered "normal" outbound traffic.
    private let allowlistedPorts: Set<Int> = [
        80, 443, 53, 22, 587, 465, 993, 995, 143, 110, 25, 8080, 8443
    ]

    // MARK: - NEFilterDataProvider

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        Self.logger.info("NickNetFilter: content filter starting")
        publishHealth()
        let timer = DispatchSource.makeTimerSource(queue: .global(qos: .utility))
        timer.schedule(deadline: .now() + NetworkProtectionSharedStore.healthPublicationInterval,
                       repeating: NetworkProtectionSharedStore.healthPublicationInterval)
        timer.setEventHandler { [weak self] in self?.publishHealth() }
        timer.resume()
        healthTimer = timer
        completionHandler(nil)
    }

    override func stopFilter(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        Self.logger.info("NickNetFilter: content filter stopping (reason: \(reason.rawValue))")
        healthTimer?.cancel()
        healthTimer = nil
        completionHandler()
    }

    private func publishHealth() {
        guard let url = NetworkProtectionSharedStore.healthURL() else {
            Self.logger.error("Could not resolve Network Filter health location")
            return
        }
        let health: [String: Any] = [
            "active": true,
            "updatedAt": Date().timeIntervalSince1970,
            "version": Bundle.main.object(
                forInfoDictionaryKey: kCFBundleVersionKey as String
            ) as? String ?? "unknown",
            // Keep health and provider configuration on the same behavior
            // version so an old running filter never receives a false green.
            "configurationVersion": NetworkProtectionConfiguration.configurationVersion,
            "failOpen": true
        ]
        do {
            try FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true,
                attributes: nil
            )
            let data = try JSONSerialization.data(withJSONObject: health)
            try data.write(to: url, options: .atomic)
            try FileManager.default.setAttributes(
                [.posixPermissions: 0o644],
                ofItemAtPath: url.path
            )
        } catch {
            Self.logger.error("Could not publish filter health: \(error.localizedDescription)")
        }
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            return .allow()
        }

        let policy = NetworkProtectionPolicy(configuration: NetworkProtectionConfiguration(
            vendorConfiguration: filterConfiguration.vendorConfiguration
        ))
        guard policy.configuration.protectionEnabled else { return .allow() }
        var endpointHost: String?
        var port = -1
        if case let .hostPort(address, endpointPort)? = socketFlow.remoteFlowEndpoint {
            if case let .name(name, _) = address {
                endpointHost = name
            } else {
                endpointHost = String(describing: address)
            }
            port = Int(endpointPort.rawValue)
        }
        let appIdentifier = signingIdentifier(for: flow.sourceAppAuditToken)
        let now = Date()
        let destinations = policy.inspectedDestinations(hostname: socketFlow.remoteHostname,
            endpoint: endpointHost, appIdentifier: appIdentifier, now: now)
        guard let host = destinations.first else { return .allow() }

        let appID = appIdentifier ?? "unknown"
        let sourceIdentity = Self.processIdentity(for: flow.sourceAppAuditToken)
        let snapshot = blocklist.currentSnapshot()
        for destination in destinations {
            let signedMatch = snapshot?.match(normalizedHost: destination, at: now)
            let verdict = policy.evaluateInspectedDestination(destination,
                isBlocklisted: { signedMatch != nil || self.scamGuardian.isExactMatch(host: $0) },
                isScam: scamGuardian.isHeuristicMatch(host:))
            if case .observe(let reason) = verdict {
                recordObservation(reason: reason, host: destination, appID: appID, port: port,
                                  signedMatch: signedMatch, sourceIdentity: sourceIdentity)
            }
        }

        // ── Layer 2: Suspicious port ──────────────────────────────────────
        if port > 1024,
           !allowlistedPorts.contains(port),
           !NetworkEventContext.isExpectedLocalDiscovery(host: host, port: port) {
            recordObservation(
                reason: .unusualPort,
                host: host,
                appID: appID,
                port: port,
                sourceIdentity: sourceIdentity
            )
        }

        // ── Layer 3: Connection-rate tracking ─────────────────────────────
        if tracker.recordAndIsAnomalous(appID: appID, remoteHost: host) {
            recordObservation(
                reason: .connectionRate,
                host: host,
                appID: appID,
                port: port,
                sourceIdentity: sourceIdentity
            )
        }

        return .allow()
    }

    /// Record review-only telemetry at most once per app/reason every five
    /// minutes. Browsers create many short-lived flows, so doing file I/O or
    /// unified logging for each flow can itself disrupt networking.
    private func recordObservation(
        reason: NetworkObservationReason,
        host: String,
        appID: String,
        port: Int,
        signedMatch: NetworkBlocklist.Match? = nil,
        sourceIdentity: (pid: Int32, pidVersion: Int32)? = nil
    ) {
        let normalizedHost = NetworkProtectionConfiguration.normalizedDomain(host) ?? host
        let throttleKey = "\(appID)|\(reason.rawValue)|\(normalizedHost)"
        let throttleInterval: TimeInterval = reason == .knownThreat ? 600 : 300
        let now = Date()
        let shouldRecord = observationThrottle.shouldRecord(
            key: throttleKey, now: now, interval: throttleInterval
        )
        guard shouldRecord else { return }

        let builtInTest = ScamGuardian.builtInTestIdentifier(normalizedHost: normalizedHost,
                                                             reason: reason, signedMatch: signedMatch)
        let isTest = signedMatch?.isTestIndicator == true || builtInTest != nil
        let event = NetworkBlockEvent(
            timestamp: now,
            host: normalizedHost,
            appIdentifier: appID == "unknown" ? nil : appID,
            decision: .observed,
            reason: reason.rawValue,
            reasonTitle: isTest
                ? "Nick test indicator"
                : reason.userTitle,
            port: port >= 0 ? port : nil,
            sourceVersion: signedMatch?.provenance.version,
            sourceIssuedAt: signedMatch?.provenance.issuedAt,
            sourceExpiresAt: signedMatch?.provenance.expiresAt,
            isTestIndicator: isTest,
            indicatorIdentifier: signedMatch?.identifier ?? builtInTest,
            sourcePID: sourceIdentity?.pid,
            sourcePIDVersion: sourceIdentity?.pidVersion
        )
        eventWriteQueue.async { [eventStore] in
            eventStore.append(event)
            DistributedNotificationCenter.default().postNotificationName(
                Notification.Name("com.ehsanazish.nick.network-observation"),
                object: nil,
                userInfo: nil,
                deliverImmediately: true
            )
        }
    }

    /// Decode only the kernel-defined pid/pidversion words from an audit token.
    /// Avoids a live process lookup on the Network Extension verdict path.
    private static func processIdentity(for auditToken: Data?) -> (pid: Int32, pidVersion: Int32)? {
        guard let auditToken, auditToken.count == MemoryLayout<UInt32>.size * 8 else {
            return nil
        }
        let bytes = [UInt8](auditToken)
        func word(_ index: Int) -> UInt32 {
            let offset = index * 4
            return UInt32(bytes[offset])
                | (UInt32(bytes[offset + 1]) << 8)
                | (UInt32(bytes[offset + 2]) << 16)
                | (UInt32(bytes[offset + 3]) << 24)
        }
        let pid = Int32(bitPattern: word(5))
        let pidVersion = Int32(bitPattern: word(7))
        guard pid > 0, pidVersion >= 0 else { return nil }
        return (pid, pidVersion)
    }

    private func signingIdentifier(for auditToken: Data?) -> String? {
        guard let auditToken else { return nil }
        let cacheKey = auditToken as NSData
        if let cached = signingIdentifierCache.object(forKey: cacheKey) {
            return cached == unknownSigningIdentifier ? nil : cached as String
        }

        let resolved: String? = Self.resolveSigningIdentifier(for: auditToken)
        signingIdentifierCache.setObject(
            resolved.map(NSString.init(string:)) ?? unknownSigningIdentifier,
            forKey: cacheKey
        )
        return resolved
    }

    private static func resolveSigningIdentifier(for auditToken: Data) -> String? {
        var code: SecCode?
        let attributes = [kSecGuestAttributeAudit: auditToken] as CFDictionary
        guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess,
              let code
        else { return nil }

        // The signing identifier is chosen by whoever signs the code: an
        // ad-hoc binary can call itself "com.google.Chrome". Only accept it as
        // an identity (and therefore as an allow-list key) when the running
        // code is validly signed by an Apple-issued certificate.
        var requirement: SecRequirement?
        guard SecRequirementCreateWithString("anchor apple generic" as CFString, [], &requirement) == errSecSuccess,
              let requirement,
              SecCodeCheckValidity(code, [], requirement) == errSecSuccess
        else { return nil }

        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(code, [], &staticCode) == errSecSuccess,
              let staticCode
        else { return nil }

        var information: CFDictionary?
        guard SecCodeCopySigningInformation(staticCode, SecCSFlags(rawValue: kSecCSSigningInformation), &information)
                == errSecSuccess,
              let dictionary = information as? [CFString: Any]
        else { return nil }
        return dictionary[kSecCodeInfoIdentifier] as? String
    }

}
