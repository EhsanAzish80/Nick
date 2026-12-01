// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

struct CleanupOutcome: Sendable {
    var movedIDs: Set<UUID> = []
    var movedBytes: Int64 = 0
    var skippedCount = 0
    var failedCount = 0

    var hasUnresolvedItems: Bool { skippedCount + failedCount > 0 }

    var summary: String {
        let size = ByteCountFormatter.string(fromByteCount: movedBytes, countStyle: .file)
        let noun = movedIDs.count == 1 ? "item" : "items"
        var parts = ["Moved \(movedIDs.count) \(noun) (\(size)) to the Trash."]
        if skippedCount > 0 { parts.append("Skipped \(skippedCount) in use by a browser.") }
        if failedCount > 0 { parts.append("Couldn’t move \(failedCount).") }
        return parts.joined(separator: " ")
    }
}

/// Executes a `CleanupPlan` by moving items to the Trash.
@MainActor @Observable
final class CleanupExecutor {

    private(set) var progress: Double = 0

    private let auditLogger: AuditLogger

    private let moveToTrash: (URL) throws -> Void

    init(auditLogger: AuditLogger, moveToTrash: @escaping (URL) throws -> Void = {
        try FileManager.default.trashItem(at: $0, resultingItemURL: nil)
    }) {
        self.moveToTrash = moveToTrash
        self.auditLogger = auditLogger
    }

    /// Moves each item in `plan` to the Trash, skipping paths used by any running browser.
    func execute(_ plan: CleanupPlan, runningBrowsers: [RunningBrowser]) async -> CleanupOutcome {
        progress = 0
        var outcome = CleanupOutcome()

        let browserCachePaths = Set(runningBrowsers.flatMap(\.cachePaths).map(\.path))
        let total = plan.itemsToClean.count
        guard total > 0 else { return outcome }

        for (idx, item) in plan.itemsToClean.enumerated() {
            // Skip if the item is inside a running browser's cache directory
            let path = item.url.path
            let inUse = browserCachePaths.contains { cachePath in
                path == cachePath || path.hasPrefix(cachePath + "/") || cachePath.hasPrefix(path + "/")
            }
            if inUse {
                outcome.skippedCount += 1
                progress = Double(idx + 1) / Double(total)
                continue
            }

            do {
                try moveToTrash(item.url)
                outcome.movedIDs.insert(item.id)
                outcome.movedBytes += item.size
                auditLogger.log(action: "trash", url: item.url, size: item.size)
            } catch {
                outcome.failedCount += 1
                auditLogger.log(action: "trash-failed: \(error.localizedDescription)", url: item.url, size: 0)
            }

            progress = Double(idx + 1) / Double(total)
        }
        return outcome
    }
}
