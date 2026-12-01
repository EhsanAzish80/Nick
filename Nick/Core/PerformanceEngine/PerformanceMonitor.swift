// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

/// MonitorProtocol conformance that bridges the PerformanceEngine into the Nick monitor pipeline.
@MainActor @Observable
final class PerformanceMonitor: MonitorProtocol {

    // MARK: MonitorProtocol
    let monitorType: MonitorType = .performance
    private(set) var isRunning = false

    // MARK: Public state (forwarded from coordinator)
    var foundItems: [JunkItem] { coordinator.foundItems }
    var scanState: PerformanceScanState { coordinator.scanState }
    private(set) var totalReclaimableBytes: Int64 = 0
    private(set) var lastScanDate: Date?

    let coordinator: PerformanceCoordinator
    private var signals: [ThreatSignal] = []

    init() {
        let auditLogger = AuditLogger()
        let executor = CleanupExecutor(auditLogger: auditLogger)
        let planner = CleanupPlanner()
        let browserDetector = BrowserDetector()

        let rules: [any ScanRule] = [
            CacheRule(),
            DerivedDataRule(),
            SimulatorDataRule(),
            SimulatorRuntimesRule(),
            SwiftPMRule(),
            IOSBackupsRule(),
            DeviceSupportRule(),
            WatchOSDeviceSupportRule(),
            XcodeDocumentationRule(),
            ArchivesRule(),
            HomebrewRule(),
            JavaScriptCacheRule(),
            PythonCacheRule(),
            GradleAndroidCacheRule(),
            ChromeCacheRule(),
            AdobeCacheRule(),
            SteamCacheRule(),
            BrowserCacheRule(),
            LogsRule(),
            InstallersRule(),
            DownloadsRule(),
            TrashRule(),
            LargeForgottenFilesRule(),
            LargeVideoFilesRule(),
            MeetingRecordingsRule(),
            LargeImageExportsRule(),
            OldZipArchivesRule(),
            ScreenRecordingExportsRule(),
            LargeDuplicateFilesRule(),
            AppleSoundLibraryRule(),
            MessagesAttachmentsRule(),
            DockerInsightRule(),
            HugeFoldersInsightRule(),
        ]

        coordinator = PerformanceCoordinator(
            rules: rules,
            executor: executor,
            planner: planner,
            browserDetector: browserDetector,
            auditLogger: auditLogger
        )
    }

    // MARK: MonitorProtocol lifecycle

    func start() async throws {
        isRunning = true
    }

    func stop() async {
        coordinator.cancelScan()
        isRunning = false
    }

    // MARK: ThreatSignalSource

    func latestSignals() async -> [ThreatSignal] {
        guard totalReclaimableBytes > 1_000_000_000 else { return [] }
        return signals
    }

    // MARK: Public API

    func runPerformanceScan(operationClient: ExtensionXPCClient? = nil) async {
        let scopes = Self.storageScanScopePaths
        let operationID = await operationClient?.beginStorageOperation(
            kind: .sizeScan,
            scopedPaths: scopes
        )
        // An installed UI scan must never run under an unapproved
        // self-suppression window. Tests and previews can omit the client.
        guard operationClient == nil || operationID != nil else { return }
        coordinator.startScan()
        // Wait for scan to complete by polling state
        while coordinator.isScanning {
            try? await Task.sleep(nanoseconds: 500_000_000)
        }
        totalReclaimableBytes = coordinator.totalReclaimableSize
        lastScanDate = Date()

        if totalReclaimableBytes > 1_000_000_000 {
            let gbString = String(format: "%.1f", Double(totalReclaimableBytes) / 1_000_000_000)
            signals = [ThreatSignal(
                source: .performance,
                severity: .low,
                title: "Performance: \(gbString) GB reclaimable",
                description: "Nick found \(coordinator.foundItems.count) junk items totalling \(gbString) GB. Run a cleanup to free space.",
                context: ThreatSignalContext()
            )]
        } else {
            signals = []
        }
        if let operationID {
            await operationClient?.finishStorageOperation(
                operationID: operationID, itemCount: 0, bytesMoved: 0
            )
        }
    }

    func startCleanup(items: [JunkItem], operationClient: ExtensionXPCClient? = nil) {
        let approvedIDs = Set(items.map(\.id))
        coordinator.selectedItemIDs = approvedIDs
        Task {
            let operationID = await operationClient?.beginStorageOperation(
                kind: .trashCleanup,
                scopedPaths: items.map { $0.url.path }
            )
            // A disconnected or rejected approval fails closed: Storage never
            // proceeds under an unapproved self-alert suppression window.
            guard operationClient == nil || operationID != nil else { return }
            let result = await coordinator.performCleanup(approvedIDs: approvedIDs)
            totalReclaimableBytes = coordinator.totalReclaimableSize
            if let operationID {
                await operationClient?.finishStorageOperation(
                    operationID: operationID,
                    itemCount: result.count,
                    bytesMoved: result.bytes
                )
            }
        }
    }

    static var browserCacheScopePaths: [String] {
        (ChromeCacheRule.cachePaths + BrowserCacheRule.cachePaths).map { $0.0.path }
    }

    /// Prefix union for every Storage rule. Credential/profile roots are not
    /// included; browser rules contribute only concrete cache subfolders.
    static var storageScanScopePaths: [String] {
        let home = ScanRuleHelpers.home
        let relativeRoots = [
            "Library/Caches", "Library/Developer", "Library/Logs",
            "Library/Android/sdk/.temp", "Library/Messages/Attachments",
            "Library/Application Support/MobileSync/Backup",
            "Library/Application Support/Adobe", "Library/Application Support/Steam",
            "Library/Containers/com.docker.docker/Data",
            "Desktop", "Documents", "Downloads", "Pictures", "Movies",
            "Music/Audio Music Apps/Plug-Ins", ".Trash", ".swiftpm", ".npm",
            ".yarn/cache", ".venv", "Developer", "Projects", ".gradle/caches",
            ".android/build-cache"
        ].map { home.appending(path: $0).path }
        let systemRoots = [
            "/Library/Application Support/GarageBand",
            "/Library/Application Support/Logic",
            "/Library/Audio/Apple Loops",
            "/Library/Caches/Homebrew", "/Library/Logs",
            "/usr/local/Homebrew/Library/Homebrew/vendor/portable-ruby",
            "/usr/local/var/homebrew", "/opt/homebrew/var/homebrew"
        ]
        return Array(Set(relativeRoots + systemRoots + browserCacheScopePaths)).sorted()
    }

    func findItemsForProcess(processPath: String) -> [JunkItem] {
        coordinator.foundItems.filter { $0.url.path.contains(processPath) }
    }
}
