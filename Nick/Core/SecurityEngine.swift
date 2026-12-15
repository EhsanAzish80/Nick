// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import Observation
import os

private struct PrivilegedSecuritySettingsPayload: Codable {
    static let schemaVersion = 1
    let schemaVersion: Int
    var trustedNames: Set<String>
    var trustedEntries: Set<TrustedProcessList.UserEntry>
    var suppressionRules: [SuppressionRule]
    var ignoredPaths: Set<String>
    var webhookURL: String?
    var notificationThresholdRaw: Int
    var verdictLearningEnabled: Bool
    var approvedDevelopmentRoots: Set<String>
    var strictModeEnabled: Bool
    var blockingKillSwitch: Bool
    var automaticProtectionUpdatesEnabled: Bool

    private enum CodingKeys: String, CodingKey {
        case schemaVersion, trustedNames, trustedEntries, suppressionRules, ignoredPaths
        case webhookURL, notificationThresholdRaw, verdictLearningEnabled, approvedDevelopmentRoots
        case strictModeEnabled, blockingKillSwitch, automaticProtectionUpdatesEnabled
    }

    init(
        schemaVersion: Int,
        trustedNames: Set<String>,
        trustedEntries: Set<TrustedProcessList.UserEntry>,
        suppressionRules: [SuppressionRule],
        ignoredPaths: Set<String>,
        webhookURL: String?,
        notificationThresholdRaw: Int,
        verdictLearningEnabled: Bool,
        approvedDevelopmentRoots: Set<String> = [],
        strictModeEnabled: Bool = false,
        blockingKillSwitch: Bool = false,
        automaticProtectionUpdatesEnabled: Bool = true
    ) {
        self.schemaVersion = schemaVersion
        self.trustedNames = trustedNames
        self.trustedEntries = trustedEntries
        self.suppressionRules = suppressionRules
        self.ignoredPaths = ignoredPaths
        self.webhookURL = webhookURL
        self.notificationThresholdRaw = notificationThresholdRaw
        self.verdictLearningEnabled = verdictLearningEnabled
        self.approvedDevelopmentRoots = approvedDevelopmentRoots
        self.strictModeEnabled = strictModeEnabled
        self.blockingKillSwitch = blockingKillSwitch
        self.automaticProtectionUpdatesEnabled = automaticProtectionUpdatesEnabled
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        schemaVersion = try container.decode(Int.self, forKey: .schemaVersion)
        trustedNames = try container.decode(Set<String>.self, forKey: .trustedNames)
        trustedEntries = try container.decode(Set<TrustedProcessList.UserEntry>.self, forKey: .trustedEntries)
        suppressionRules = try container.decode([SuppressionRule].self, forKey: .suppressionRules)
        ignoredPaths = try container.decode(Set<String>.self, forKey: .ignoredPaths)
        webhookURL = try container.decodeIfPresent(String.self, forKey: .webhookURL)
        notificationThresholdRaw = try container.decode(Int.self, forKey: .notificationThresholdRaw)
        verdictLearningEnabled = try container.decodeIfPresent(
            Bool.self,
            forKey: .verdictLearningEnabled
        ) ?? false
        approvedDevelopmentRoots = try container.decodeIfPresent(
            Set<String>.self, forKey: .approvedDevelopmentRoots
        ) ?? []
        strictModeEnabled = try container.decodeIfPresent(Bool.self, forKey: .strictModeEnabled) ?? false
        blockingKillSwitch = try container.decodeIfPresent(Bool.self, forKey: .blockingKillSwitch) ?? false
        automaticProtectionUpdatesEnabled = try container.decodeIfPresent(
            Bool.self, forKey: .automaticProtectionUpdatesEnabled
        ) ?? true
    }
}

enum MenuBarAttentionState: Int, Comparable, Sendable {
    case protected
    case review
    case urgent

    static func < (lhs: Self, rhs: Self) -> Bool {
        lhs.rawValue < rhs.rawValue
    }

    static func evaluate(_ alerts: [ThreatAlert]) -> Self {
        alerts.reduce(.protected) { current, alert in
            guard alert.severity != .info else { return current }
            switch alert.evidenceState() {
            case .fileNoLongerExists, .processEnded:
                return current
            case .fileAvailable, .processActive, .historical:
                return max(current, alert.severity >= .high ? .urgent : .review)
            }
        }
    }
}

struct IncidentActionApproval: Sendable {
    let authorizationExternalForm: Data?
}

enum IncidentActionAuthorizationResult: Sendable {
    case approved(IncidentActionApproval)
    case approvalCancelled
    case targetMissing
    case protectionDisconnected
    case versionMismatch(appBuild: String, extensionBuild: String)
    case rejected
}

private struct PendingIncidentAction {
    let id: UUID
    let action: IncidentActionKind
    let alertID: UUID
    let mutation: (ThreatAlert, SuppressionRule?) -> Void
}

extension ThreatAlert {
    var isTestIndicator: Bool {
        contributingSignals.contains { $0.metadata["category"] == "test" }
    }

    var isTamperEvidence: Bool {
        contributingSignals.contains { $0.metadata["reason"] == "endpoint_tamper_observed" }
    }

    var isBlockedTamperEvidence: Bool {
        contributingSignals.contains {
            ($0.metadata["reason"] == "endpoint_tamper_observed"
                || $0.metadata["reason"] == "nick_signal_denied")
                && $0.metadata["tamperDisposition"] == "blocked"
        }
    }

    /// Whether this alert still has evidence a user can act on. Keeping this in
    /// Core gives the sidebar badge, Alerts view, and menu-bar state one source
    /// of truth instead of letting persisted, expired evidence disagree.
    var hasActionableEvidence: Bool {
        // A denied or legacy tamper attempt is historical evidence of an
        // operation Nick handled. Whether the target exists afterward cannot
        // erase that evidence.
        if isTamperEvidence { return true }
        switch evidenceState() {
        case .fileNoLongerExists, .processEnded:
            return false
        case .fileAvailable, .processActive, .historical:
            return true
        }
    }

    /// Whether this incident should ask the user for a decision. Informational
    /// observations remain in Activity history, but do not make Home or badges
    /// look unsafe. Protected evidence stays actionable even if consumer copy
    /// maps it to a calm presentation.
    var isActionableUserFinding: Bool {
        guard hasActionableEvidence else { return false }
        if hasProtectedEvidence { return true }
        guard severity != .info else { return false }
        return UserFacingAlertBuilder.shared.build(from: self).severity != .safe
    }

    func isVisibleInActiveAlerts(showInformational: Bool) -> Bool {
        hasActionableEvidence && (isActionableUserFinding || showInformational)
    }
}

// MARK: - SecurityEngine

/// Central coordinator that owns all detection monitors and the threat correlator.
///
/// `SecurityEngine` is the single source of truth for the security state exposed
/// to the UI layer. All mutations happen on the `@MainActor` to avoid data races
/// with the `@Observable` macro's property tracking.
///
/// Monitors are started concurrently via a `TaskGroup`. Each monitor drains its
/// signals into `ThreatCorrelator`, which evaluates the hardcoded rule set and
/// appends alerts to `alerts`.
///
/// - Note: `SecurityEngine` does **not** import SwiftUI — it lives in `Core/`.
@MainActor
@Observable
final class SecurityEngine {

    // MARK: - Published State

    /// All threat alerts produced by the correlator since the last `reset()`.
    private(set) var alerts: [ThreatAlert] = []

    /// Invalidates SwiftUI observers when only per-user seen state changes.
    /// The evidence and review state remain untouched.
    private var unseenIncidentRevision = 0

    /// Stable deduplication keys for alerts the user has explicitly dismissed.
    /// Persisted by the root-owned incident store so dismissals survive restart.
    private(set) var dismissedAlertKeys: Set<String> = []

    /// The most recent set of system audit results.
    private(set) var auditResults: [SystemCheckResult] = []

    /// Firewall allowlist audit run alongside the system audit.
    private(set) var firewallAllowlist: FirewallAllowlistResult?

    /// The most recent persistence snapshot.
    private(set) var persistenceItems: [PersistenceItem] = []

    /// The most recent process snapshot.
    private(set) var processes: [NickProcessInfo] = []

    /// The most recent network connection snapshot.
    private(set) var connections: [NetworkConnectionInfo] = []

    /// Whether any monitor is currently running.
    private(set) var isScanning = false

    /// The last error thrown during a scan, if any.
    private(set) var lastError: Error?

    /// URL from Finder "Scan with Nick" context menu. The scanner view
    /// consumes this on appear and starts a targeted scan. Set by the
    /// `.nickScanFileRequest` notification handler in `MainWindowView`.
    var pendingFinderScanURL: URL?

    /// Alert selected from a system notification. The main window routes to
    /// Activity/Alerts and the simple activity view consumes this identifier
    /// to present the matching incident.
    var pendingNotificationAlertID: UUID?

    /// Nil until the requested incident has arrived. Reading this tracks the
    /// observable alert collection without comparing entire arrays in the view.
    var pendingNotificationAlert: ThreatAlert? {
        guard let id = pendingNotificationAlertID else { return nil }
        return alerts.first { $0.id == id }
    }

    func takePendingNotificationAlert() -> ThreatAlert? {
        guard let alert = pendingNotificationAlert else { return nil }
        pendingNotificationAlertID = nil
        markIncidentSeen(alert.id)
        return alert
    }

    /// The most recent threat score from the real-time ML pipeline (0.0–1.0).
    var currentThreatScore: Double = 0.0

    /// Whether the real-time pipeline is running, stopped, or degraded.
    var activePipelineStatus: PipelineStatus = .stopped

    /// Paths discarded by the bounded app-side FSEvents scan queue.
    private(set) var fileEventDroppedCount = 0

    func recordFileEventDroppedCount(_ count: Int) {
        fileEventDroppedCount = max(0, count)
    }

    /// Set when an incident action could not be authenticated against the active
    /// extension. The request stays pending so the user can retry after upgrade.
    private(set) var incidentActionRetryMessage: String?

    /// The date of the most recent scan completion.
    var lastScanDate: Date?

    // MARK: - Lifetime Statistics (persisted to UserDefaults)

    /// Date Nick first launched on this system. Set once and never reset.
    private(set) var monitoringSince: Date = Date()

    /// Total number of full scans completed since installation.
    private(set) var totalScanCount: Int = 0

    /// Lifetime count of non-info threats detected across all scans.
    private(set) var totalThreatsDetected: Int = 0

    /// Date of the most recent YARA deep scan.
    var lastDeepScanDate: Date? = nil

    /// Number of files scanned in the most recent YARA deep scan.
    var lastDeepScanFileCount: Int = 0

    /// App-lifetime deep scanner. Keeping this on the engine allows a scan and its
    /// progress/results to survive sidebar navigation and Scan view reconstruction.
    private(set) var deepScanner = DeepScanner()

    /// The trusted process list used to suppress false positive signals.
    ///
    /// Changing this takes effect on the next `runFullScan()` call.
    /// The user-trusted subset is automatically persisted to `UserDefaults`.
    var trustedProcessList = TrustedProcessList() { didSet { persistSecuritySettingsIfReady() } }

    /// Active suppression rules. Persisted to UserDefaults as JSON.
    var suppressionRules: [SuppressionRule] = [] { didSet { persistSecuritySettingsIfReady() } }
    var deepScanIgnoredPaths: Set<String> = [] { didSet { persistSecuritySettingsIfReady() } }
    var webhookURLString: String? { didSet { persistSecuritySettingsIfReady() } }
    var notificationThreshold: SignalSeverity = .high { didSet { persistSecuritySettingsIfReady() } }
    private(set) var verdictLearningEnabled = false
    private(set) var strictModeEnabled = false
    private(set) var blockingKillSwitch = false
    private(set) var automaticProtectionUpdatesEnabled = true
    var approvedDevelopmentRoots: Set<String> = [] { didSet { persistSecuritySettingsIfReady() } }
    private var securitySettingsPersistence: ((Data, Data?) -> Void)?
    private var nextSecuritySettingsAuthorization: Data?
    private var installingSecuritySettings = false

    var suppressionRuleMigrationNotices: [String] {
        UserDefaults.standard.stringArray(forKey: "suppressionRuleMigrationNotices") ?? []
    }

    func dismissSuppressionMigrationNotices() {
        UserDefaults.standard.removeObject(forKey: "suppressionRuleMigrationNotices")
    }

    func prepareLegacySecuritySettingsMigration() -> Data {
        let defaults = UserDefaults.standard
        let names = Set(defaults.stringArray(forKey: "userTrustedProcesses") ?? [])
        let entries = defaults.data(forKey: "userTrustedProcessIdentities")
            .flatMap { try? JSONDecoder().decode(Set<TrustedProcessList.UserEntry>.self, from: $0) }
            ?? []
        let legacyRules = defaults.data(forKey: "suppressionRulesData")
            .flatMap { try? JSONDecoder().decode([SuppressionRule].self, from: $0) }
            ?? []
        let migrated = SuppressionRule.migrateLegacySignedProcessRules(legacyRules) {
            SignatureValidator.shared.evaluate(binaryPath: $0)
        }
        defaults.set(migrated.notices, forKey: "suppressionRuleMigrationNotices")
        let ignored = Set((defaults.string(forKey: "deepScanIgnoredPaths") ?? "")
            .split(separator: "\n").map { DeepScanner.canonicalPath(String($0)) })
        let payload = PrivilegedSecuritySettingsPayload(
            schemaVersion: PrivilegedSecuritySettingsPayload.schemaVersion,
            trustedNames: names,
            trustedEntries: entries,
            suppressionRules: migrated.rules,
            ignoredPaths: ignored,
            webhookURL: defaults.string(forKey: "webhookURL"),
            notificationThresholdRaw: defaults.object(forKey: "notificationThresholdRaw") as? Int
                ?? SignalSeverity.high.rawValue,
            verdictLearningEnabled: false,
            approvedDevelopmentRoots: [],
            strictModeEnabled: false,
            blockingKillSwitch: false,
            automaticProtectionUpdatesEnabled: true
        )
        return (try? JSONEncoder().encode(payload)) ?? Data("{}".utf8)
    }

    func installPrivilegedSecuritySettings(
        payload: Data,
        persistence: @escaping (Data, Data?) -> Void
    ) throws {
        let settings = try JSONDecoder().decode(PrivilegedSecuritySettingsPayload.self, from: payload)
        guard settings.schemaVersion == PrivilegedSecuritySettingsPayload.schemaVersion else {
            throw CocoaError(.coderInvalidValue)
        }
        installingSecuritySettings = true
        trustedProcessList = TrustedProcessList(
            userTrusted: settings.trustedNames,
            userEntries: settings.trustedEntries
        )
        suppressionRules = settings.suppressionRules
        deepScanIgnoredPaths = settings.ignoredPaths
        webhookURLString = settings.webhookURL
        notificationThreshold = SignalSeverity(rawValue: settings.notificationThresholdRaw) ?? .high
        verdictLearningEnabled = settings.verdictLearningEnabled
        approvedDevelopmentRoots = settings.approvedDevelopmentRoots
        strictModeEnabled = settings.strictModeEnabled
        blockingKillSwitch = settings.blockingKillSwitch
        automaticProtectionUpdatesEnabled = settings.automaticProtectionUpdatesEnabled
        installingSecuritySettings = false
        securitySettingsPersistence = persistence
        NotificationManager.shared.notificationThreshold = notificationThreshold
        PrivilegedWebhookSettings.setURL(webhookURLString)

        let defaults = UserDefaults.standard
        ["userTrustedProcesses", "userTrustedProcessIdentities", "suppressionRulesData",
         "deepScanIgnoredPaths", "webhookURL", "notificationThresholdRaw",
         "verdictLearningEnabled"].forEach {
            defaults.removeObject(forKey: $0)
        }
    }

    /// Attaches a user-presence authorization to exactly the next settings
    /// mutation. The extension still decides whether the change is reducing
    /// and verifies the right independently.
    func authorizeNextSecuritySettingsWrite(with externalForm: Data) {
        nextSecuritySettingsAuthorization = externalForm
    }

    private func persistSecuritySettingsIfReady() {
        guard !installingSecuritySettings, let securitySettingsPersistence else { return }
        let payload = PrivilegedSecuritySettingsPayload(
            schemaVersion: PrivilegedSecuritySettingsPayload.schemaVersion,
            trustedNames: trustedProcessList.userTrusted,
            trustedEntries: trustedProcessList.userEntries,
            suppressionRules: suppressionRules,
            ignoredPaths: deepScanIgnoredPaths,
            webhookURL: webhookURLString,
            notificationThresholdRaw: notificationThreshold.rawValue,
            verdictLearningEnabled: verdictLearningEnabled,
            approvedDevelopmentRoots: approvedDevelopmentRoots,
            strictModeEnabled: strictModeEnabled,
            blockingKillSwitch: blockingKillSwitch,
            automaticProtectionUpdatesEnabled: automaticProtectionUpdatesEnabled
        )
        guard let data = try? JSONEncoder().encode(payload) else { return }
        NotificationManager.shared.notificationThreshold = notificationThreshold
        PrivilegedWebhookSettings.setURL(webhookURLString)
        let authorization = nextSecuritySettingsAuthorization
        nextSecuritySettingsAuthorization = nil
        securitySettingsPersistence(data, authorization)
    }

    // MARK: - Overall Health Score (0–100)

    /// Computed security health score: 100 = all clear, 0 = critical issues.
    var healthScore: Int {
        guard !auditResults.isEmpty else { return -1 }
        let failCount = auditResults.filter { $0.status == .fail }.count
        let warnCount = auditResults.filter { $0.status == .warning }.count
        let alertBonus = min(alerts.filter { $0.severity >= .high }.count * 10, 40)
        let raw = 100 - (failCount * 15) - (warnCount * 5) - alertBonus
        return max(0, raw)
    }

    /// Returns `true` once the first full scan has completed and audit results are populated.
    var hasCompletedFirstScan: Bool { !auditResults.isEmpty }

    /// Highest attention level among alerts that are still actionable. Historical
    /// records whose file/process has gone away do not keep the menu-bar icon red.
    var menuBarAttentionState: MenuBarAttentionState {
        let minimum: MenuBarAttentionState = protectionSensorsRunning == true ? .protected : .review
        return max(minimum, MenuBarAttentionState.evaluate(activeActionableAlerts))
    }

    /// Consumer-facing alerts that still have actionable evidence.
    var activeActionableAlerts: [ThreatAlert] {
        activeActionablePresentations.map(\.technicalDetail)
    }

    var activeActionablePresentations: [UserFacingAlert] {
        let byAlertID = Dictionary(visibleIncidents.map { ($0.alert.id, $0) },
                                   uniquingKeysWith: { first, _ in first })
        return userFacingAlerts.filter { presentation in
            if let incident = byAlertID[presentation.id] { return incident.requiresAttention }
            return IncidentDisplayStatus(alert: presentation.technicalDetail).contributesToProtectionStatus
        }
    }

    /// Observable projection for views that need incident metadata in addition
    /// to the alert. Reading IncidentStore directly bypasses Observation.
    var visibleIncidents: [SecurityIncident] {
        _ = incidentPresentationRevision
        return incidentStore.incidents
    }

    /// Per-user notification badge count. Seeing an incident clears only this
    /// badge state; it does not review evidence or alter ProtectionStatus.
    var unseenIncidentCount: Int {
        _ = unseenIncidentRevision
        return incidentSeenStore.unseenCount(in: incidentStore.incidents)
    }

    func markIncidentSeen(_ alertID: UUID) {
        guard let incident = incidentStore.incidents.first(where: { $0.alert.id == alertID }) else { return }
        incidentSeenStore.markSeen(
            id: incident.alert.id,
            occurrenceCount: incident.alert.occurrenceCount
        )
        unseenIncidentRevision &+= 1
    }

    func incident(for alert: ThreatAlert) -> SecurityIncident? {
        _ = incidentPresentationRevision
        return incidentStore.incidents.first { $0.alert.id == alert.id }
    }

    func displayStatus(for alert: ThreatAlert) -> IncidentDisplayStatus {
        incident(for: alert)?.displayStatus ?? IncidentDisplayStatus(alert: alert)
    }

    func isVisibleInActiveAlerts(_ alert: ThreatAlert, showInformational: Bool) -> Bool {
        let status = displayStatus(for: alert)
        return status.contributesToProtectionStatus || (showInformational && status == .observed)
    }

    private var protectionSensorsRunning: Bool? {
        endpointAvailability().sensorRunning.map { $0 && activePipelineStatus == .running }
    }

    /// Canonical status/count consumed by every top-level protection surface.
    var protectionStatus: ProtectionStatus {
        protectionStatus(actionableAlerts: activeActionableAlerts)
    }

    func protectionStatus(actionableAlerts: [ThreatAlert]) -> ProtectionStatus {
        ProtectionStatus.evaluate(
            actionableAlerts: actionableAlerts.filter { !$0.isTestIndicator },
            incidents: incidentStore.incidents.filter { !$0.alert.isTestIndicator },
            auditIssueCount: auditResults.filter { $0.status.requiresAttention }.count,
            sensorRunning: protectionSensorsRunning
        )
    }

    // MARK: - Private

    private let auditor: SystemAuditor
    private let persistence = PersistenceWatcher()
    private let procMon    = ProcessMonitor()
    private let netMon     = NetworkAnalyzer()
    private let avCapture  = AVCaptureMonitor()
    let correlator = ThreatCorrelator()
    private(set) var incidentStore = IncidentStore()
    private let incidentSeenStore: IncidentSeenStore
    /// Invalidates presentation derived from the nested IncidentStore after
    /// review, allow, dismiss, resolve, remediation, or recurrence mutations.
    private var incidentPresentationRevision: UInt64 = 0
    /// True only after the authoritative root-owned incident snapshot has been
    /// installed. Live providers must not enter the incident pipeline before
    /// this flips: local pre-bootstrap generations cannot be durably confirmed.
    private(set) var incidentStoreReady = false
    private let durableIncidentNotifications = DurableIncidentNotificationQueue()
    private var incidentActionAuthorizer: ((UUID, IncidentActionKind) async -> IncidentActionAuthorizationResult)?
    private var nextIncidentStoreAuthorization: Data?
    private var pendingIncidentAction: PendingIncidentAction?

    /// Phase 7 — Performance / disk-cleanup engine.
    private(set) var performanceMonitor: PerformanceMonitor?

    /// Consumer-friendly wrappers around every active `ThreatAlert`.
    /// Rebuilt automatically whenever `mergeAlerts` is called.
    /// Use this in simple-mode UI instead of reading `alerts` directly.
    private(set) var userFacingAlerts: [UserFacingAlert] = []

    /// Shared local explainer used by both the full scan path and the real-time
    /// pipeline so every new alert gets deterministic display text.
    let explainer = AlertExplainer()

    /// Historical scan snapshots powering sparkline charts in the Overview.
    let scanHistory = ScanHistory()

    /// Running activity log displayed in the Overview's Recent Activity feed.
    let activityLog = ActivityLog()

    private let logger = Logger(subsystem: "com.ehsanazish.nick", category: "SecurityEngine")
    private let networkIngestLogger = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "NetworkIngest"
    )

    /// Stored handle for the running scan. Kept on the engine so the task outlives
    /// any SwiftUI view scope — panel hide/show cannot cancel it.
    private var scanTask: Task<Void, Never>?

    // MARK: - Init

    let endpointAvailability: @MainActor () -> EndpointHealth.Availability

    init(incidentSeenDefaults: UserDefaults = .standard,
         endpointAvailability: @escaping @MainActor () -> EndpointHealth.Availability = { .unavailable },
         xprotectProvider: @escaping @MainActor () async -> XProtectAuditEvidence? = { nil }) {
        self.auditor = SystemAuditor(xprotectProvider: xprotectProvider)
        self.endpointAvailability = endpointAvailability
        incidentSeenStore = IncidentSeenStore(defaults: incidentSeenDefaults)
        incidentStore.configure(
            trustedProcessList: trustedProcessList,
            suppressionRules: suppressionRules,
            verdictLearningEnabled: verdictLearningEnabled
        )
        deepScanner.engine = self
        procMon.processDidUpdate = { [weak self] updated in
            self?.applyResolvedProcess(updated)
        }
        avCapture.signalHandler = { [weak self] signal in
            guard let self else { return }
            _ = await self.ingestLiveFinding(
                signal,
                score: 0.55,
                recommendedAction: "Confirm that camera or microphone use matches what you are doing."
            )
        }
        let ud = UserDefaults.standard
        if let stored = ud.object(forKey: "nickMonitoringSince") as? Date {
            monitoringSince = stored
        } else {
            ud.set(monitoringSince, forKey: "nickMonitoringSince")
        }
        totalScanCount        = ud.integer(forKey: "nickTotalScanCount")
        totalThreatsDetected  = ud.integer(forKey: "nickTotalThreatsDetected")
        lastDeepScanDate      = ud.object(forKey: "nickLastDeepScanDate") as? Date
        lastDeepScanFileCount = ud.integer(forKey: "nickLastDeepScanFileCount")
        syncAlertsFromStore()

        // One-time purge: remove false-positive raw-IP alerts produced before the
        // private-network / bogus-address filters were added (v2 filter set).
        // The flag is set permanently so this runs exactly once per install.
        if !ud.bool(forKey: "nickRawIPFalsePositivePurgedV2") {
            let before = alerts.count
            incidentStore.removeIncidents {
                $0.alert.title == "Outbound connection to raw IP address"
            }
            alerts = incidentStore.visibleAlerts
            if alerts.count != before {
                logger.info("Purged \(before - self.alerts.count) stale raw-IP false-positive alert(s)")
            }
            ud.set(true, forKey: "nickRawIPFalsePositivePurgedV2")
        }

        // Phase 7: initialise performance monitor
        performanceMonitor = PerformanceMonitor()
        rebuildUserFacingAlerts()
    }

    /// Mirrors asynchronous signing updates from `ProcessMonitor` into the
    /// published snapshot used by the Processes table.
    private func applyResolvedProcess(_ updated: NickProcessInfo) {
        guard let index = ProcessMonitor.matchingIndex(for: updated, in: processes) else { return }
        processes[index] = updated
    }

    // MARK: - Public API

    func prepareLegacyIncidentMigration() -> Data? {
        try? incidentStore.prepareLegacyMigration()
    }

    func installPrivilegedIncidentStore(
        payload: Data,
        persistence: @escaping (Data, UInt64, Data?) -> Void,
        authorizer: @escaping (UUID, IncidentActionKind) async -> IncidentActionAuthorizationResult,
        removeLegacyState: Bool
    ) throws {
        incidentStoreReady = false
        try incidentStore.installPrivilegedSnapshot(payload) { [weak self] payload, generation in
            let authorization = self?.nextIncidentStoreAuthorization
            self?.nextIncidentStoreAuthorization = nil
            persistence(payload, generation, authorization)
        }
        incidentActionAuthorizer = authorizer
        if removeLegacyState {
            incidentStore.removeLegacyPersistence()
        }
        syncAlertsFromStore()
        incidentStoreReady = true
        logger.info("Restored \(self.alerts.count) root-owned incident(s)")
    }

    func confirmIncidentStorePersistence(generation: UInt64) {
        incidentStore.confirmDurablePersistence(generation: generation)
        let confirmedAlerts = durableIncidentNotifications.confirm(generation: generation)
        let bannerIDs = Set(confirmedAlerts.map(\.id))
        let refreshes = durableIncidentNotifications.confirmRefreshes(generation: generation)
            .filter { !bannerIDs.contains($0.id) }
        guard !confirmedAlerts.isEmpty || !refreshes.isEmpty else { return }
        Task { @MainActor in
            for alert in refreshes { await NotificationManager.shared.refreshDelivered(for: alert) }
            let (formatter, outputs) = buildPipeline()
            var deliveredAlertIDs: [UUID] = []
            for alert in confirmedAlerts {
                if await NotificationManager.shared.send(for: alert) {
                    deliveredAlertIDs.append(alert.id)
                }
                await emitAlert(alert, formatter: formatter, outputs: outputs)
            }
            if !deliveredAlertIDs.isEmpty {
                _ = incidentStore.markNotificationsDelivered(alertIDs: deliveredAlertIDs, at: Date())
            }
        }
    }

    var networkIngestCursorEventIDs: Set<UUID>? {
        incidentStore.networkIngestCursor?.deliveredEventIDs
    }

    @discardableResult
    func initializeNetworkIngestCursor(eventIDs: Set<UUID>) -> UInt64 {
        incidentStore.initializeNetworkIngestCursor(eventIDs: eventIDs)
    }

#if DEBUG
    /// Validation-only retention flood. This deliberately enters through the
    /// same privileged IncidentStore persistence boundary as live findings,
    /// but is absent from Release builds.
    func debugRunRetentionFlood() -> String {
        guard incidentStoreReady else { return "FAILED: incident store is not ready" }
        let criticalIDs = Set(incidentStore.incidents.compactMap {
            $0.alert.severity == .critical ? $0.id : nil
        })
        guard !criticalIDs.isEmpty else { return "FAILED: no critical incident exists to preserve" }

        let evictedBefore = incidentStore.evictedIncidentCount
        let candidates = (0..<126).map { index in
            let ruleIndex = index % 6
            let process = NickProcessInfo(
                pid: Int32(60_000 + index),
                path: "/private/tmp/nick-retention-noise-\(index)",
                name: "nick-retention-noise-\(index)",
                parentPID: 1,
                parentName: "launchd",
                signingStatus: .signed(
                    teamID: "RETENTION\(index)",
                    signingID: "com.ehsanazish.nick.retention.\(index)"
                )
            )
            let signal = ThreatSignal(
                source: .process,
                severity: .info,
                title: "Retention validation noise",
                description: "Harmless validation-only retention evidence.",
                context: ThreatSignalContext(
                    processInfo: process,
                    metadata: [
                        "rule": "debug_retention_noise_\(ruleIndex)",
                        "class": "audit"
                    ]
                )
            )
            return ThreatAlert(
                score: 0,
                content: AlertContent(
                    title: signal.title,
                    description: signal.description,
                    severity: .info,
                    recommendedAction: "No action needed."
                ),
                contributingSignals: [signal],
                timestamp: signal.timestamp
            )
        }

        configureIncidentStore()
        let result = incidentStore.ingest(candidates)
        syncAlertsFromStore()
        let retainedCriticalIDs = Set(incidentStore.incidents.compactMap {
            $0.alert.severity == .critical ? $0.id : nil
        })
        let noiseCounts = Dictionary(grouping: incidentStore.incidents.filter {
            $0.alert.contributingSignals.filter { signal in
                signal.metadata["rule"]?.hasPrefix("debug_retention_noise_") == true
            }.isEmpty == false
        }) { incident in
            incident.alert.contributingSignals.filter {
                $0.metadata["rule"]?.hasPrefix("debug_retention_noise_") == true
            }.first?.metadata["rule"] ?? "unknown"
        }
        let maximumNoisePerRule = noiseCounts.values.map { $0.count }.max() ?? 0
        let criticalPreserved = criticalIDs.isSubset(of: retainedCriticalIDs)
        let evictedDelta = incidentStore.evictedIncidentCount - evictedBefore
        let generation = result.outcomes.compactMap(\.generation).max() ?? 0
        return "injected=126 retained=\(incidentStore.incidents.count) "
            + "evictedDelta=\(evictedDelta) perRuleMax=\(maximumNoisePerRule) "
            + "criticalPreserved=\(criticalPreserved) "
            + "generation=\(generation) durable=\(!incidentStore.hasUnconfirmedChanges)"
    }

    func debugRetentionFloodPersistenceStatus() -> String {
        "retained=\(incidentStore.incidents.count) "
            + "evicted=\(incidentStore.evictedIncidentCount) "
            + "durable=\(!incidentStore.hasUnconfirmedChanges)"
    }

    func debugCleanRetentionFlood() -> String {
        guard incidentStoreReady else { return "FAILED: incident store is not ready" }
        let before = incidentStore.incidents.count
        incidentStore.removeIncidents { incident in
            incident.alert.contributingSignals.filter { signal in
                signal.metadata["rule"]?.hasPrefix("debug_retention_noise_") == true
            }.isEmpty == false
        }
        syncAlertsFromStore()
        return "removed=\(before - incidentStore.incidents.count) "
            + "retained=\(incidentStore.incidents.count) "
            + "evicted=\(incidentStore.evictedIncidentCount) "
            + "durable=\(!incidentStore.hasUnconfirmedChanges)"
    }
#endif

    /// Removes incident history only. Learning, dismissals, suppression rules,
    /// trusted processes, expected cooldowns, and settings remain unchanged.
    func clearIncidentHistory() {
        alerts = []
        totalThreatsDetected = 0
        UserDefaults.standard.set(0, forKey: "nickTotalThreatsDetected")
        UserDefaults.standard.removeObject(forKey: "nickPersistedAlerts")
        incidentStore.clearIncidentHistory()
        syncAlertsFromStore()
    }

    /// Launches a full security scan as an independent, stored task.
    ///
    /// The scan task is owned by `SecurityEngine` — not by any SwiftUI view scope.
    /// Hiding or reopening the panel has no effect on a scan in progress.
    /// Concurrent calls while a scan is in progress are ignored.
    func runFullScan(onCompletion: (@MainActor @Sendable () async -> Void)? = nil) {
        guard !isScanning else { return }
        // Unstructured Task inherits @MainActor from the call site, so all state
        // mutations inside run on @MainActor without needing MainActor.run {}.
        // It is NOT a child of any view task and cannot be cancelled by SwiftUI.
        scanTask = Task { [weak self] in
            await self?.performFullScan()
            await onCompletion?()
        }
    }

    private func performFullScan() async {
        isScanning = true
        lastError = nil
        logger.info("Full scan started")

        // Propagate the current trusted process configuration to monitors and
        // the one post-correlation policy boundary.
        procMon.trustedProcessList = trustedProcessList
        configureIncidentStore()

        var genuinelyNew: [ThreatAlert] = []

        await startAuditor()
        guard isScanning else { return }
        genuinelyNew += await ingestSignals(await auditor.latestSignals())
        activityLog.log(
            icon: "checkmark.shield", color: "green",
            title: "System audit complete",
            subtitle: "\(auditor.results.count) check\(auditor.results.count == 1 ? "" : "s") · \(auditor.results.filter { $0.status == .pass }.count) passed"
        )

        await startPersistence()
        guard isScanning else { return }
        genuinelyNew += await ingestSignals(await persistence.latestSignals())
        activityLog.log(
            icon: "checkmark.circle", color: "green",
            title: "Persistence check passed",
            subtitle: "\(persistence.items.count) launch item\(persistence.items.count == 1 ? "" : "s") verified"
        )

        await startProcMon()
        guard isScanning else { return }
        genuinelyNew += await ingestSignals(await procMon.latestSignals())

        await startNetMon()
        guard isScanning else { return }
        genuinelyNew += await ingestSignals(await netMon.latestSignals())
        activityLog.log(
            icon: "network", color: "green",
            title: "Network baseline updated",
            subtitle: "\(netMon.connections.count) connection\(netMon.connections.count == 1 ? "" : "s") fingerprinted"
        )

        await startAVCapture()
        guard isScanning else { return }
        genuinelyNew += await ingestSignals(await avCapture.latestSignals())

        auditResults     = auditor.results
        persistenceItems = persistence.items
        processes        = procMon.processes
        connections      = netMon.connections

        genuinelyNew = Array(Dictionary(grouping: genuinelyNew, by: IncidentStore.incidentKey(for:))
            .compactMap { $0.value.max(by: { $0.severity < $1.severity }) })
        for alert in genuinelyNew {
            if await NotificationManager.shared.send(for: alert) {
                _ = incidentStore.markNotificationDelivered(alertID: alert.id, at: Date())
            }
            let (fmt, outs) = buildPipeline()
            await emitAlert(alert, formatter: fmt, outputs: outs)
        }
        isScanning = false
        scanTask = nil
        lastScanDate = Date()
        totalScanCount += 1
        let newThreatCount = genuinelyNew.filter { !$0.isTestIndicator }.count
        if newThreatCount > 0 { totalThreatsDetected += newThreatCount }
        let ud = UserDefaults.standard
        ud.set(totalScanCount, forKey: "nickTotalScanCount")
        ud.set(totalThreatsDetected, forKey: "nickTotalThreatsDetected")

        // Record a snapshot for sparkline charts.
        scanHistory.record(
            processes: processes.count,
            network: connections.count,
            persistence: persistenceItems.count,
            auditIssues: auditResults.filter { $0.status.requiresAttention }.count,
            health: healthScore
        )

        // Log overall scan completion.
        let totalItems = processes.count + connections.count + persistenceItems.count + auditResults.count
        activityLog.log(
            icon: "shield.checkered", color: "blue",
            title: "Full system scan completed",
            subtitle: "\(totalItems) items checked · \(newThreatCount) threat\(newThreatCount == 1 ? "" : "s")"
        )

        // Log each actionable threat alert.
        for alert in genuinelyNew {
            activityLog.log(
                icon: "exclamationmark.triangle", color: "red",
                title: "Threat detected: \(alert.title)",
                subtitle: "\(alert.severity.displayName) · \(alert.contributingSignals.count) signal\(alert.contributingSignals.count == 1 ? "" : "s")"
            )
        }

        logger.info("Full scan complete — \(genuinelyNew.count) new incidents, health: \(self.healthScore)")
    }

    // MARK: - Private monitor starters (for async let decomposition)

    private func startAuditor() async {
        do { try await auditor.start() } catch {
            logger.error("SystemAuditor failed: \(error.localizedDescription)")
        }
        firewallAllowlist = await auditor.checkFirewallAllowlist()
    }

    private func startPersistence() async {
        do { try await persistence.start() } catch {
            logger.error("PersistenceWatcher failed: \(error.localizedDescription)")
        }
    }

    private func startProcMon() async {
        do { try await procMon.start() } catch {
            logger.error("ProcessMonitor failed: \(error.localizedDescription)")
        }
    }

    private func startNetMon() async {
        do { try await netMon.start() } catch {
            logger.error("NetworkAnalyzer failed: \(error.localizedDescription)")
        }
    }

    private func startAVCapture() async {
        do { try await avCapture.start() } catch {
            logger.error("AVCaptureMonitor failed: \(error.localizedDescription)")
        }
    }

    /// Clears all collected data and alerts.
    func reset() async {
        alerts = []
        userFacingAlerts = []
        auditResults = []
        firewallAllowlist = nil
        persistenceItems = []
        processes = []
        connections = []
        await correlator.flush()
    }

    /// Shared ingestion boundary used by full scans, quick ticks, Deep Scan and
    /// FSEvents. Correlation stays deterministic; the incident store then applies
    /// trust, suppression and dedup exactly once and persists the explanation.
    @discardableResult
    func ingestSignals(_ signals: [ThreatSignal]) async -> [ThreatAlert] {
        guard !signals.isEmpty else { return [] }
        var candidates = await correlator.ingestAndCorrelateNew(signals.map(Evidence.init(signal:)))
        for index in candidates.indices {
            let topFeatures: [(name: String, contribution: Double)] = candidates[index]
                .contributingSignals.prefix(5).map {
                    ($0.title, Double($0.severity.rawValue) / 4.0)
                }
            candidates[index].explanation = await explainer.explain(
                alert: candidates[index],
                topFeatures: topFeatures
            )
        }
        configureIncidentStore()
        let result = await incidentStore.ingestValidatingPreferences(candidates)
        alerts = result.visibleAlerts
        rebuildUserFacingAlerts()
        return result.newlyActionable
    }

    /// Sends an already-classified source finding through the same incident,
    /// suppression, deduplication, explanation and notification boundary as
    /// correlated monitor output. Sources such as Endpoint Security and the
    /// Network Extension have already applied their detector-specific rule.
    @discardableResult
    func ingestLiveFinding(
        _ signal: ThreatSignal,
        score: Double,
        recommendedAction: String,
        notify: Bool = true
    ) async -> IncidentIngestOutcome {
        var alert = ThreatAlert(
            score: score,
            content: AlertContent(
                title: signal.title,
                description: signal.description,
                severity: signal.severity,
                recommendedAction: recommendedAction
            ),
            contributingSignals: [signal],
            timestamp: signal.timestamp
        )
        alert.explanation = await explainer.explain(
            alert: alert,
            topFeatures: [(signal.title, Double(signal.severity.rawValue) / 4.0)]
        )
        configureIncidentStore()
        let result = await incidentStore.ingestValidatingPreferences([alert])
        alerts = result.visibleAlerts
        rebuildUserFacingAlerts()
#if DEBUG
        precondition(result.outcomes.count == 1, "A live finding must produce exactly one ingest outcome")
#endif
        guard result.outcomes.count == 1 else { return .failed }
        let outcome = result.outcomes[0]
        switch outcome {
        case .persisted(let generation), .coalesced(let generation):
            // Keep historical evidence and review state while skipping startup banners.
            guard notify else { break }
            durableIncidentNotifications.stage(result.newlyActionable, for: generation)
            durableIncidentNotifications.stageRefreshes(result.notificationRefreshes, for: generation)
            if result.newlyActionable.isEmpty {
                networkIngestLogger.info(
                    "notification skipped id=\(signal.id.uuidString, privacy: .public) reason=no-actionable-candidate generation=\(generation, privacy: .public)"
                )
            } else {
                networkIngestLogger.info(
                    "notification staged id=\(signal.id.uuidString, privacy: .public) count=\(result.newlyActionable.count, privacy: .public) generation=\(generation, privacy: .public)"
                )
            }
        case .suppressedByPolicy(let reason):
            networkIngestLogger.info(
                "notification skipped id=\(signal.id.uuidString, privacy: .public) reason=policy-\(reason, privacy: .public)"
            )
        case .failed:
            networkIngestLogger.error(
                "notification skipped id=\(signal.id.uuidString, privacy: .public) reason=ingest-failed"
            )
        }
        return outcome
    }

    /// Adds a single alert from the real-time pipeline. Repeat evidence updates
    /// the existing incident rather than creating another card.
    @MainActor
    @discardableResult
    func addAlert(_ alert: ThreatAlert) async -> [ThreatAlert] {
        configureIncidentStore()
        let result = await incidentStore.ingestValidatingPreferences([alert])
        alerts = result.visibleAlerts
        rebuildUserFacingAlerts()
        return result.newlyActionable
    }

    /// Merges new alerts from the real-time pipeline by stable incident identity.
    /// Alerts whose `deduplicationKey` has been previously dismissed are silently dropped.
    func mergeAlerts(_ newAlerts: [ThreatAlert]) async {
        configureIncidentStore()
        alerts = await incidentStore.ingestValidatingPreferences(newAlerts).visibleAlerts
        rebuildUserFacingAlerts()
    }

    private func rebuildUserFacingAlerts() {
        let builder = UserFacingAlertBuilder.shared
        userFacingAlerts = alerts.map { builder.build(from: $0) }
    }

    private func syncAlertsFromStore() {
        alerts = incidentStore.visibleAlerts
        dismissedAlertKeys = incidentStore.dismissedAlertDeduplicationKeys
        rebuildUserFacingAlerts()
        incidentPresentationRevision &+= 1
    }

    var learnedReviewEntries: [LearnedReviewEntry] {
        incidentStore.learnedReviewEntries.sorted { $0.lastConfirmedAt > $1.lastConfirmedAt }
    }

    var legacyDismissalTombstones: [IncidentDismissalTombstone] {
        incidentStore.legacyDismissalTombstones
    }

    func setVerdictLearningEnabled(_ enabled: Bool, authorizationExternalForm: Data? = nil) {
        if enabled { nextSecuritySettingsAuthorization = authorizationExternalForm }
        verdictLearningEnabled = enabled
        persistSecuritySettingsIfReady()
        configureIncidentStore()
    }

    func setStrictModeEnabled(_ enabled: Bool, authorizationExternalForm: Data? = nil) {
        if !enabled { nextSecuritySettingsAuthorization = authorizationExternalForm }
        strictModeEnabled = enabled
        persistSecuritySettingsIfReady()
    }

    func setBlockingKillSwitch(_ enabled: Bool, authorizationExternalForm: Data? = nil) {
        if enabled { nextSecuritySettingsAuthorization = authorizationExternalForm }
        blockingKillSwitch = enabled
        persistSecuritySettingsIfReady()
    }

    func setAutomaticProtectionUpdatesEnabled(_ enabled: Bool, authorizationExternalForm: Data? = nil) {
        if !enabled { nextSecuritySettingsAuthorization = authorizationExternalForm }
        automaticProtectionUpdatesEnabled = enabled
        persistSecuritySettingsIfReady()
    }

    func resetLearnedEntry(id: UUID) {
        incidentStore.resetLearnedEntry(id: id)
    }

    func resetLearnedDecisions() {
        incidentStore.resetAllLearnedEntries()
    }

    func resetLegacyDismissal(incidentKey: String) {
        incidentStore.resetLegacyDismissal(incidentKey: incidentKey)
        syncAlertsFromStore()
    }

    func exportLearnedEntries() throws -> Data {
        try incidentStore.exportLearnedEntries()
    }

    private func configureIncidentStore() {
        incidentStore.configure(
            trustedProcessList: trustedProcessList,
            suppressionRules: suppressionRules,
            verdictLearningEnabled: verdictLearningEnabled
        )
    }

    /// Removes a single alert by ID and persists its `deduplicationKey` so it
    /// is suppressed on future scans until that dismissal is reset.
    func dismissAlert(_ id: UUID) {
        performAuthenticatedIncidentAction(.dismissed, alertID: id) { [weak self] alert, _ in
            SignalTelemetry.shared.record(signals: alert.contributingSignals, verdict: .falsePositive)
            self?.incidentStore.performAuthenticatedUserAction(.dismissed, alertID: id)
        }
    }

    /// Records an explicit review verdict through the extension-validated
    /// incident action path. Merely opening or closing the detail never calls
    /// this method.
    func markAlertReviewed(_ id: UUID) {
        performAuthenticatedIncidentAction(.reviewed, alertID: id) { [weak self] _, _ in
            self?.incidentStore.performAuthenticatedUserAction(.reviewed, alertID: id)
        }
    }

    /// Hides the current alert without classifying it as a false positive or
    /// suppressing future detections of the same pattern.
    func hideAlert(_ id: UUID) {
        performAuthenticatedIncidentAction(.hidden, alertID: id) { [weak self] _, _ in
            self?.incidentStore.performAuthenticatedUserAction(.hidden, alertID: id)
        }
    }

    /// Acknowledges this exact, non-critical behavior for 24 hours. Exact malware
    /// detections cannot be muted; reviewable shell-profile and SSH-key changes
    /// may be acknowledged so normal developer workflows do not alert repeatedly.
    func allowAlertOnce(_ id: UUID) {
        performAuthenticatedIncidentAction(.allowedOnce, alertID: id) { [weak self] alert, _ in
            SignalTelemetry.shared.record(signals: alert.contributingSignals, verdict: .falsePositive)
            self?.incidentStore.performAuthenticatedUserAction(.allowedOnce, alertID: id)
        }
    }

    /// Review-only behavior retains its existing learning/suppression flow.
    /// Eligible protected observations receive a notification-only preference;
    /// this never grants file access, actor-wide trust or an enforcement allow.
    func alwaysAllowBehavior(from alertID: UUID) {
        // Adding a settings preference requires the existing reducing-action
        // authorization even when the incident itself is only marked reviewed.
        performAuthenticatedIncidentAction(.alwaysAllowed, alertID: alertID) { [weak self] alert, preference in
            if alert.hasProtectedEvidence {
                guard let self else { return }
                guard let current = self.alerts.first(where: { $0.id == alertID }),
                      let approvedContext = SuppressionRule.protectedNotificationFingerprint(for: alert),
                      SuppressionRule.protectedNotificationFingerprint(for: current) == approvedContext,
                      let preference, preference.protectedNotificationContext == approvedContext else {
                    self.incidentActionRetryMessage = "Nick could not verify an eligible exact notification preference. Protection and alerts are unchanged."
                    return
                }
                self.incidentStore.performAuthenticatedUserAction(.reviewed, alertID: alertID, notificationPreferenceContext: preference.protectedNotificationContext)
                self.suppressionRules = self.suppressionRules.filter {
                    $0.protectedNotificationContext != preference.protectedNotificationContext
                } + [preference]
                self.configureIncidentStore()
                self.syncAlertsFromStore()
                return
            }
            guard let self,
                  let process = TrustedProcessList.eligibleProcess(in: alert),
                  case .signed(let teamID, let signingID?) = process.signingStatus,
                  !teamID.isEmpty, !signingID.isEmpty else {
                // Unsigned/name-only identities are trivial to impersonate. They
                // may be accepted once, but never receive persistent trust.
                return
            }
            let name = process.name
            let signedIdentity = "\(teamID)|\(signingID)"
            SignalTelemetry.shared.record(signals: alert.contributingSignals, verdict: .falsePositive)
            let contributesToLearning = incidentStore.isEligibleForVerdictLearning(alert)
            incidentStore.performAuthenticatedUserAction(.alwaysAllowed, alertID: alertID)
            if !contributesToLearning {
                suppressionRules.append(SuppressionRule(
                    type: .signedProcess,
                    value: signedIdentity,
                    note: "Accepted \(name) for this behavior",
                    behaviorContext: SuppressionRule.contextFingerprint(for: alert),
                    expiresAt: Calendar.current.date(byAdding: .day, value: 7, to: Date())
                ))
                // Remove only repeats of this same behavior. Different activity
                // from the same app remains visible and reviewable.
                configureIncidentStore()
            }
            syncAlertsFromStore()
        }
    }

    func canQuietProtectedNotifications(_ alert: ThreatAlert) -> Bool {
        SuppressionRule.protectedNotificationFingerprint(for: alert) != nil
    }

    /// Whether this review action feeds the two-occurrence local learning
    /// flow instead of installing an immediate seven-day suppression rule.
    func contributesToVerdictLearning(_ alert: ThreatAlert) -> Bool {
        incidentStore.isEligibleForVerdictLearning(alert)
    }

    /// Removes a resolved alert (threat was killed / deleted) without adding its
    /// `deduplicationKey` to `dismissedAlertKeys`.  The same threat pattern will
    /// reappear in the alert list if the binary is re-run.
    func resolveAlert(_ id: UUID) {
        performAuthenticatedIncidentAction(.resolved, alertID: id) { [weak self] alert, _ in
            SignalTelemetry.shared.record(signals: alert.contributingSignals, verdict: .truePositive)
            self?.incidentStore.performAuthenticatedUserAction(.resolved, alertID: id)
        }
    }

    /// The extension has already validated the protection right and advanced
    /// the FIM baseline. Retire the matching actionable incident without a
    /// second prompt while retaining it in the persisted audit history.
    func resolveAcknowledgedFIMIncident(_ id: UUID) {
        incidentStore.performAuthenticatedUserAction(.resolved, alertID: id)
        syncAlertsFromStore()
    }

    func canReassessDetection(_ alert: ThreatAlert) -> Bool {
        incidentStore.reassessmentTarget(for: alert) != nil || incidentStore.legacyReassessmentSignal(for: alert) != nil
    }

    func reassessDetection(_ alert: ThreatAlert, using client: ExtensionXPCClient,
                           scanFinished: @escaping () -> Void = {},
                           completion: @escaping (Bool) -> Void) {
        guard let target = incidentStore.reassessmentTarget(for: alert) else {
            guard let signal = incidentStore.legacyReassessmentSignal(for: alert), let path = signal.fileInfo?.path else {
                completion(false); return
            }
            client.recoverLegacyReassessment(path: path, threatName: signal.title, timestamp: signal.timestamp) { [weak self] receipt in
                guard let self, let receipt,
                      self.incidentStore.acceptRecoveredReassessment(receipt, for: alert) else {
                    scanFinished(); completion(false); return
                }
                self.reassessDetection(alert, using: client, scanFinished: scanFinished, completion: completion)
            }
            return
        }
        client.requestReassessFile(path: target.path, expectedSHA256: target.sha256) { [weak self] clean in
            scanFinished()
            guard let self, clean else { completion(false); return }
            self.performAuthenticatedIncidentAction(.resolved, alertID: alert.id) { [weak self] current, _ in
                guard let self, current.lastSeen == alert.lastSeen,
                      current.occurrenceCount == alert.occurrenceCount,
                      self.incidentStore.reassessmentTarget(for: current)?.sha256 == target.sha256 else {
                    completion(false); return
                }
                self.incidentStore.recordVerifiedReassessment(alertID: alert.id, expectedHash: target.sha256)
                completion(true)
            }
        }
    }

    /// Records the outcome of a user-initiated quarantine attempt in the
    /// canonical root-owned incident. Manual failures deliberately do not
    /// enqueue a notification because the user is already looking at the
    /// result.
    func recordManualQuarantineFailure(_ failure: QuarantineFailure, alertID: UUID) {
        incidentStore.recordQuarantineFailure(alertID: alertID, failure: failure)
        syncAlertsFromStore()
    }

    func recordManualQuarantineSuccess(alertID: UUID) {
        incidentStore.recordQuarantineSuccess(alertID: alertID)
        syncAlertsFromStore()
    }

    private func performAuthenticatedIncidentAction(
        _ action: IncidentActionKind,
        alertID: UUID,
        mutation: @escaping (ThreatAlert, SuppressionRule?) -> Void
    ) {
        guard alerts.contains(where: { $0.id == alertID }) else { return }
        pendingIncidentAction = PendingIncidentAction(
            id: UUID(),
            action: action,
            alertID: alertID,
            mutation: mutation
        )
        attemptPendingIncidentAction()
    }

    func retryPendingIncidentAction() {
        attemptPendingIncidentAction()
    }

    func cancelPendingIncidentAction() {
        pendingIncidentAction = nil
        incidentActionRetryMessage = nil
    }

    private func attemptPendingIncidentAction() {
        guard let request = pendingIncidentAction,
              let incidentActionAuthorizer,
              let alert = alerts.first(where: { $0.id == request.alertID }) else {
            incidentActionRetryMessage = "Nick's security extension is not ready. Your action was not applied. Retry when protection reconnects."
            return
        }
        incidentActionRetryMessage = nil
        Task { @MainActor [weak self] in
            let result = await incidentActionAuthorizer(request.alertID, request.action)
            guard let self else { return }
            guard self.pendingIncidentAction?.id == request.id else { return }
            guard case .approved(let approval) = result else {
                switch result {
                case .approvalCancelled:
                    self.incidentActionRetryMessage = "Approval was cancelled. Your action was not applied."
                case .targetMissing:
                    self.incidentActionRetryMessage = "This item is no longer in Nick's protected record. Refresh Activity and try again."
                case .protectionDisconnected:
                    self.incidentActionRetryMessage = "Protection is not connected. Your action was not applied."
                case .versionMismatch(let appBuild, let extensionBuild):
                    self.incidentActionRetryMessage = "App and protection versions differ (app \(appBuild), protection \(extensionBuild)). Nick may still be updating; reopen Nick after the update completes."
                case .rejected:
                    self.incidentActionRetryMessage = "Protection refused this action. Refresh Activity and try again."
                case .approved:
                    break
                }
                return
            }
            var preference: SuppressionRule?
            if request.action == .alwaysAllowed, alert.hasProtectedEvidence,
               let current = self.alerts.first(where: { $0.id == request.alertID }),
               let context = SuppressionRule.protectedNotificationFingerprint(for: alert),
               SuppressionRule.protectedNotificationFingerprint(for: current) == context {
                // Keep one-use authorization data out of shared state across this await.
                preference = await self.incidentStore.protectedNotificationPreference(for: alert)
                guard self.pendingIncidentAction?.id == request.id else { return }
            }
            self.nextIncidentStoreAuthorization = approval.authorizationExternalForm
            self.nextSecuritySettingsAuthorization = approval.authorizationExternalForm
            self.incidentActionRetryMessage = nil
            request.mutation(alert, preference)
            // A guarded mutation may decide it cannot safely change state.
            // Do not let that approval authorize a later, unrelated write.
            self.nextIncidentStoreAuthorization = nil
            self.nextSecuritySettingsAuthorization = nil
            self.pendingIncidentAction = nil
            self.syncAlertsFromStore()
        }
    }

    /// Cancels an in-progress scan, clearing all progress state immediately.
    ///
    /// Cancels the stored `scanTask` (cooperative cancellation) and resets all
    /// progress state. Each stage in `performFullScan` checks `guard isScanning`
    /// so remaining stages are skipped and no partial results are committed.
    func cancelScan() {
        guard isScanning else { return }
        scanTask?.cancel()
        scanTask = nil
        isScanning = false
    }

    // MARK: - Private Helpers

    /// Records the completion of a YARA deep scan and persists the stats.
    func recordDeepScan(fileCount: Int) {
        lastDeepScanDate      = Date()
        lastDeepScanFileCount = fileCount
        let ud = UserDefaults.standard
        ud.set(lastDeepScanDate, forKey: "nickLastDeepScanDate")
        ud.set(fileCount, forKey: "nickLastDeepScanFileCount")
    }

    // MARK: - YARA File Scanning

    /// Lazily-created YARA engine used for on-demand file scanning.
    private var yaraEngine: YARAEngine?

    /// Lazily-created exact-hash scanner backed by the validated bundled catalog.
    private var bundledHashFileScanner: BundledHashFileScanner?

    /// Each detector contributes its own findings and coverage, including when
    /// the other detector is unavailable during setup or while reading a file.
    func scanWithCoverage(at url: URL) async throws -> ManualScanOutcome {
        if yaraEngine == nil {
            let rulesDir = Bundle.main.resourceURL?.appendingPathComponent("Rules").path ?? ""
            yaraEngine = try? YARAEngine(rulesDirectory: rulesDir)
        }
        if bundledHashFileScanner == nil {
            bundledHashFileScanner = try? BundledHashFileScanner(bundle: .main)
        }
        let engine = yaraEngine
        let hashScanner = bundledHashFileScanner
        let work = Task.detached(priority: .utility) {
            @Sendable func patterns(_ file: URL) throws -> [YARAMatch] {
                guard let engine else { throw YARAError.noRulesCompiled }
                return try engine.scanFileBlocking(at: file.path)
            }
            @Sendable func hash(_ file: URL) throws -> YARAMatch? {
                guard let hashScanner else { throw BundledHashFileScanner.ScannerError.catalogMissing }
                return try hashScanner.scanFile(at: file)
            }
            try Task.checkCancellation()
            if url.hasDirectoryPath {
                return try ManualScanOutcome.scanFolder(url, yara: patterns, hash: hash)
            }
            return ManualScanOutcome.scanFile(url, yara: patterns, hash: hash)
        }
        return try await withTaskCancellationHandler { try await work.value } onCancel: { work.cancel() }
    }
}
