// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Darwin
import Foundation

/// The size estimate, bounded reads and content identity come from one regular
/// file descriptor. Opening nonblocking also avoids waiting on a replaced FIFO.
final class OpenedScanFile {
    let handle: FileHandle
    let identity: FileIdentity

    init?(path: String) {
        let fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC)
        guard fd >= 0 else { return nil }
        var info = stat()
        guard fstat(fd, &info) == 0, (info.st_mode & S_IFMT) == S_IFREG, info.st_size >= 0 else {
            Darwin.close(fd)
            return nil
        }
        handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        identity = FileIdentity(stat: info)
    }

    func isUnchanged(at path: String) -> Bool {
        var info = stat()
        return fstat(handle.fileDescriptor, &info) == 0
            && FileIdentity(stat: info) == identity && FileIdentity(path: path) == identity
    }

    /// Never issue a whole-file read: one extra byte distinguishes growth from
    /// a complete small snapshot. A nonmatching size falls back to streaming.
    func smallContents(limit: Int) throws -> Data? {
        guard identity.size <= limit, identity.size < Int.max else { return nil }
        let contents = try handle.read(upToCount: Int(identity.size) + 1) ?? Data()
        return contents.count == identity.size ? contents : nil
    }
}

/// Shared with the app test host so tests exercise the extension's actual reader.
enum StreamingFileHasher {
    static let chunkSize = 1_024 * 1_024

    static func sha256(path: String, expectedIdentity: FileIdentity? = nil, onChunk: (Int) -> Void = { _ in }) -> String? {
        guard let file = OpenedScanFile(path: path),
              expectedIdentity == nil || expectedIdentity == file.identity,
              let hash = sha256(file: file, onChunk: onChunk),
              file.isUnchanged(at: path) else { return nil }
        return hash
    }

    static func sha256(file: OpenedScanFile, onChunk: (Int) -> Void) -> String? {
        var hasher = SHA256()
        var remaining = file.identity.size
        do {
            try file.handle.seek(toOffset: 0)
            while remaining > 0 {
                // Consume and drain each Foundation buffer inside this pool.
                let count = try autoreleasepool {
                    let budget = Int(min(Int64(chunkSize), remaining))
                    guard let chunk = try file.handle.read(upToCount: budget), !chunk.isEmpty else { return 0 }
                    hasher.update(data: chunk)
                    onChunk(chunk.count)
                    return chunk.count
                }
                guard count > 0 else { return nil }
                remaining -= Int64(count)
            }
        } catch {
            return nil
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
