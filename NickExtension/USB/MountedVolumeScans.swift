// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

/// A queued worker belongs to exactly one mount at its path, even if a later
/// mount reuses the same volume name. Keep the registration until unmount.
final class MountedVolumeScans: @unchecked Sendable {
    struct Mount: Equatable {
        let path: String
        fileprivate let generation: UUID
    }

    private let lock = NSLock()
    private struct Registration {
        let generation: UUID
        var eligible: Bool
    }
    private var registrations: [String: Registration] = [:]

    func register(path: String, eligible: Bool = true) -> Mount? {
        lock.withLock {
            guard registrations[path] == nil else { return nil }
            let mount = Mount(path: path, generation: UUID())
            registrations[path] = Registration(generation: mount.generation, eligible: eligible)
            return mount
        }
    }

    /// Admission only: never perform volume resolution on the ES reader thread.
    /// Pending generations are registered now so unmount can cancel a stalled
    /// metadata request before it is allowed to start a scan.
    @discardableResult
    func prepare(
        path: String, on queue: DispatchQueue,
        isEligible: @escaping (Mount) -> Bool,
        ready: @escaping (Mount) -> Void
    ) -> Mount? {
        guard let mount = register(path: path, eligible: false) else { return nil }
        queue.async { [self] in
            guard isCurrent(mount) else { return }
            let eligible = isEligible(mount)
            let accepted = lock.withLock { () -> Bool in
                guard registrations[path]?.generation == mount.generation else { return false }
                guard eligible else {
                    registrations.removeValue(forKey: path)
                    return false
                }
                registrations[path]?.eligible = true
                return true
            }
            if accepted { ready(mount) }
        }
        return mount
    }

    func unmount(path: String) {
        lock.withLock { _ = registrations.removeValue(forKey: path) }
    }

    func isCurrent(_ mount: Mount) -> Bool {
        lock.withLock { registrations[mount.path]?.generation == mount.generation }
    }

    func contains(filePath: String) -> Bool {
        lock.withLock {
            registrations.contains { path, registration in
                registration.eligible && (filePath == path || filePath.hasPrefix(path + "/"))
            }
        }
    }
}
