// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

/// Facts returned by Apple's tool. A file timestamp is not an update verdict.
struct XProtectAuditEvidence: Codable, Equatable, Sendable {
    let installedVersion: String?
    let installedAt: Date?
    let availableVersion: String?
    let checkedAt: Date

    enum Assessment: String, Sendable { case current, updateAvailable, unverified }

    func assessment(at now: Date) -> Assessment {
        guard now.timeIntervalSince(checkedAt) >= -60,
              now.timeIntervalSince(checkedAt) <= 3600,
              let installed = Self.versionNumber(installedVersion),
              let available = Self.versionNumber(availableVersion) else { return .unverified }
        if available > installed { return .updateAvailable }
        return available == installed ? .current : .unverified
    }

    static func versionNumber(_ text: String?) -> UInt64? {
        guard let text, !text.isEmpty, text.count <= 12,
              text.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return nil }
        return UInt64(text)
    }

    static func parse(installed: String?, available: String?, checkedAt: Date) -> Self {
        func object(_ text: String?) -> [String: Any] {
            guard let text, text.utf8.count <= 8192,
                  let value = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { return [:] }
            return value
        }
        let local = object(installed), remote = object(available)
        let installedVersion = local["xprotect_bundle_version"] as? String
        let availableVersion = remote["xprotect_update_version"] as? String
        let date = (local["xprotect_bundle_install_date"] as? String)
            .flatMap { ISO8601DateFormatter().date(from: $0) }
        return Self(
            installedVersion: versionNumber(installedVersion) == nil ? nil : installedVersion,
            installedAt: date.flatMap { $0 <= checkedAt ? $0 : nil },
            availableVersion: versionNumber(availableVersion) == nil ? nil : availableVersion,
            checkedAt: checkedAt
        )
    }
}

/// Separate from ES processing. Concurrent requests share one bounded read-only
/// operation; repeated audit runs cannot create a process/network storm.
actor XProtectAuditProbe {
    enum Query: Sendable, Equatable { case installed, available }
    typealias Runner = @Sendable (Query) async -> String?
    private let runner: Runner
    private var cached: XProtectAuditEvidence?
    private var inFlight: Task<XProtectAuditEvidence, Never>?

    init(runner: @escaping Runner = { query in
        try? await ScanCommand.run("/usr/bin/xprotect",
            arguments: [query == .installed ? "version" : "check", "--json"],
            timeout: .seconds(8), maximumBytes: 8192)
    }) { self.runner = runner }

    func snapshot(now: Date = Date()) async -> XProtectAuditEvidence {
        if let inFlight { return await inFlight.value }
        if let cached {
            let ttl: TimeInterval = cached.assessment(at: now) == .unverified ? 60 : 1800
            let age = now.timeIntervalSince(cached.checkedAt)
            if age >= 0 && age < ttl { return cached }
        }
        let runner = runner
        let task = Task {
            async let installed = runner(.installed)
            async let available = runner(.available)
            return await XProtectAuditEvidence.parse(installed: installed, available: available, checkedAt: now)
        }
        inFlight = task
        let result = await task.value
        cached = result
        inFlight = nil
        return result
    }
}
