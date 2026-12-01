// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

/// Orchestrates parallel rule scanning and cleanup.
@MainActor @Observable
final class PerformanceCoordinator {

    private(set) var scanState: PerformanceScanState = .idle
    private(set) var foundItems: [JunkItem] = []
    private(set) var totalReclaimableSize: Int64 = 0
    var selectedItemIDs: Set<UUID> = []

    var isScanning: Bool {
        if case .scanning = scanState { return true }
        return false
    }

    private let rules: [any ScanRule]
    private let executor: CleanupExecutor
    private let planner: CleanupPlanner
    private let browserDetector: BrowserDetector
    private let auditLogger: AuditLogger
    private var scanTask: Task<Void, Never>?

    init(rules: [any ScanRule],
         executor: CleanupExecutor,
         planner: CleanupPlanner,
         browserDetector: BrowserDetector,
         auditLogger: AuditLogger) {
        self.rules = rules
        self.executor = executor
        self.planner = planner
        self.browserDetector = browserDetector
        self.auditLogger = auditLogger
    }

    func startScan() {
        guard !isScanning else { return }
        scanTask?.cancel()
        foundItems = []
        totalReclaimableSize = 0
        selectedItemIDs = []

        scanState = .scanning(progress: 0, currentCategory: nil)
        scanTask = Task {
            let ruleCount = rules.count
            let allItems = await collectScanResults(ruleCount: ruleCount)

            guard !Task.isCancelled else {
                scanState = .idle
                return
            }

            foundItems = allItems.sorted { $0.size > $1.size }
            totalReclaimableSize = foundItems.reduce(0) { $0 + $1.size }
            // Auto-select safe items
            selectedItemIDs = Set(foundItems.filter { $0.riskLevel == .safe }.map(\.id))
            scanState = .readyToClean(totalSize: totalReclaimableSize, itemCount: foundItems.count)
        }
    }

    /// Runs all scan rules in parallel and returns their combined results.
    /// Extracted into its own method so the `addTask` closure stays ≤ 2 levels
    /// deep (one level inside `withTaskGroup`) rather than three levels deep
    /// inside `startScan`'s `Task` closure.
    private func collectScanResults(ruleCount: Int) async -> [JunkItem] {
        var allItems: [JunkItem] = []
        var completed = 0
        await withTaskGroup(of: [JunkItem].self) { group in
            for rule in rules {
                group.addTask { await rule.scan() }
            }
            for await batch in group {
                guard !Task.isCancelled else { break }
                allItems.append(contentsOf: batch)
                completed += 1
                let progress = Double(completed) / Double(ruleCount)
                scanState = .scanning(progress: progress, currentCategory: batch.first?.category.displayName)
            }
        }
        return allItems
    }

    func cancelScan() {
        scanTask?.cancel()
        scanTask = nil
        scanState = .idle
    }

    func startCleanup() {
        guard case .readyToClean = scanState else { return }
        Task {
            _ = await performCleanup()
        }
    }

    func reviewRemainingItems() {
        if case .completed = scanState, !foundItems.isEmpty {
            scanState = .readyToClean(totalSize: totalReclaimableSize, itemCount: foundItems.count)
        }
    }

    func performCleanup(approvedIDs: Set<UUID>? = nil) async -> (count: Int, bytes: Int64) {
        switch scanState {
        case .readyToClean, .completed: break
        default: return (0, 0)
        }
        let plan = planner.plan(from: foundItems, selectedIDs: approvedIDs ?? selectedItemIDs)
        guard plan.itemsToClean.isEmpty == false else { return (0, 0) }
        let runningBrowsers = browserDetector.runningBrowsers()
        scanState = .cleaning(progress: 0, freedSize: 0)
        let outcome = await executor.execute(plan, runningBrowsers: runningBrowsers)
        foundItems.removeAll { outcome.movedIDs.contains($0.id) }
        selectedItemIDs.subtract(outcome.movedIDs)
        totalReclaimableSize = foundItems.reduce(0) { $0 + $1.size }
        scanState = .completed(outcome)
        return (outcome.movedIDs.count, outcome.movedBytes)
    }
}
