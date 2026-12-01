// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import os

// MARK: - EmailAttachmentMonitor

/// Identifies supported mail directories and attachment types that warrant a
/// bounded content scan after an Endpoint Security modified-close event.
final class EmailAttachmentMonitor: @unchecked Sendable {

    // MARK: - Types

    /// Attribution for a suspicious email attachment event.
    struct AttachmentEvent: Sendable {
        /// Absolute path to the file that was written.
        let filePath: String
        /// Mail client that owns the directory (e.g. "Apple Mail").
        let source: String
        /// Whether this format is supported by the live attachment scanner.
        let isScanCandidate: Bool
        let timestamp: Date
    }

    // MARK: - Private

    private let lock = NSLock()
    private var oversized = 0
    var oversizedAttachmentCount: Int { lock.withLock { oversized } }
    func recordOversizedAttachment() { lock.withLock { oversized += 1 } }

    /// Additional executable and installer formats covered by generic signatures.
    private let dangerousExtensions: Set<String> = [
        // Windows executables (frequently mailed as malware)
        "exe", "scr", "bat", "cmd", "pif", "com",
        // Script files
        "js", "jse", "vbs", "vbe", "wsf", "wsh", "ps1",
        // macOS executables, scripts, and installers
        "app", "command", "action", "dmg", "pkg", "mpkg", "scpt", "applescript",
        "terminal", "workflow", "iso", "img",
        // Macro-enabled Office documents
        "docm", "xlsm", "pptm", "dotm", "xlam",
    ]

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "EmailAttachmentMonitor"
    )

    // MARK: - Public API

    /// Returns the mail-client name if `filePath` is inside a mail-app
    /// directory, or `nil` if it is not an email-sourced file.
    func source(forPath filePath: String) -> String? {
        EmailAttachmentPolicy.source(for: filePath)
    }

    /// Returns true for formats supported by generic signatures or bundled mail rules.
    func isScanCandidate(_ filePath: String) -> Bool {
        let ext = (filePath as NSString).pathExtension.lowercased()
        return dangerousExtensions.contains(ext) || EmailAttachmentPolicy.candidateExtensions.contains(ext)
    }

    /// Convenience method called from `ES_EVENT_TYPE_NOTIFY_CLOSE` handler.
    ///
    /// - Returns: An `AttachmentEvent` when the file is from a mail client,
    ///   `nil` otherwise.
    func evaluate(filePath: String) -> AttachmentEvent? {
        guard let source = source(forPath: filePath) else { return nil }
        let dangerous = isScanCandidate(filePath)
        Self.logger.info("Email attachment detected from \(source): \(filePath.lastPathComponent)")
        return AttachmentEvent(
            filePath: filePath,
            source: source,
            isScanCandidate: dangerous,
            timestamp: Date()
        )
    }
}

// MARK: - String Helper

private extension String {
    var lastPathComponent: String { (self as NSString).lastPathComponent }
}
