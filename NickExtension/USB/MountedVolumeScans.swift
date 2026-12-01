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
    private var registrations: [String: UUID] = [:]

    func register(path: String) -> Mount? {
        lock.withLock {
            guard registrations[path] == nil else { return nil }
            let mount = Mount(path: path, generation: UUID())
            registrations[path] = mount.generation
            return mount
        }
    }

    func unmount(path: String) {
        lock.withLock { _ = registrations.removeValue(forKey: path) }
    }

    func isCurrent(_ mount: Mount) -> Bool {
        lock.withLock { registrations[mount.path] == mount.generation }
    }

    func contains(filePath: String) -> Bool {
        lock.withLock {
            registrations.keys.contains { filePath == $0 || filePath.hasPrefix($0 + "/") }
        }
    }
}
