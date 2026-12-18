// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import CryptoKit
import Foundation
#if NICK_UNIT_TESTS
@testable import Nick
#endif
import os

struct QuarantineVolumeInfo: Equatable {
    let isReadOnly: Bool
    let name: String?
}

// MARK: - QuarantineManager

/// Moves detected threat files into a locked vault, records metadata in a
/// SQLite database, and provides restore / permanent-delete operations.
///
/// **Vault:** `/Library/Application Support/com.ehsanazish.nick/Quarantine/`
///
/// Each quarantined file is:
/// - Renamed to `<sha256>-<record-id>.quarantine` (prevents accidental execution)
/// - Chmod'd to `0o000` (no read/write/execute for anyone)
/// - All extended attributes stripped via `removexattr(2)`
/// - A companion `<sha256>-<record-id>.meta.json` written in the same directory
/// - Persisted in `QuarantineDatabase` for display and restore operations
final class QuarantineManager {

    /// Raised when the path was replaced after review but before the move.
    /// The extension turns this into a durable high-severity incident.
    var onReviewedFileSwap: ((String) -> Void)?

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "QuarantineManager"
    )

    private let vaultPath: String
    private let database:  QuarantineDatabase
    private let volumeInfo: (String) -> QuarantineVolumeInfo?
    private let moveItem: (String, String) throws -> Void
    private let afterMove: (String) throws -> Void
    private let beforeRestoreCommit: () throws -> Void
    private let openVaultForRecovery: (String) -> Int32
    private let vaultLock = NSLock()
    private var checkedRecoveryMetadata = false

    // MARK: - Init

    /// - Parameter supportDir: The `com.ehsanazish.nick` app-support directory.
    ///   Both the vault subfolder and the SQLite DB are created here.
    init(
        supportDir: String,
        volumeInfo: @escaping (String) -> QuarantineVolumeInfo? = QuarantineManager.volumeInfo,
        moveItem: @escaping (String, String) throws -> Void = { source, destination in
            // An exclusive rename either preserves the reviewed inode or fails before touching it.
            guard renamex_np(source, destination, UInt32(RENAME_EXCL)) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        },
        afterMove: @escaping (String) throws -> Void = { _ in
            // Production quarantine needs no post-move hook; tests inject one
            // to exercise failures after the filesystem move succeeds.
        },
        beforeRestoreCommit: @escaping () throws -> Void = {},
        openVaultForRecovery: @escaping (String) -> Int32 = { open($0, O_RDONLY | O_NOFOLLOW | O_NONBLOCK) }
    ) {
        vaultPath = (supportDir as NSString).appendingPathComponent("Quarantine")
        let dbPath = (supportDir as NSString).appendingPathComponent("quarantine.db")

        database = QuarantineDatabase(dbPath: dbPath)
        self.volumeInfo = volumeInfo
        self.moveItem = moveItem
        self.afterMove = afterMove
        self.beforeRestoreCommit = beforeRestoreCommit
        self.openVaultForRecovery = openVaultForRecovery

        // Ensure vault directory exists (root-owned, 0700)
        try? FileManager.default.createDirectory(
            atPath: vaultPath,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
    }

    /// A lost index can be reconstructed from the vault's own regular files. Imported
    /// records stay incomplete when their bytes or lockdown state cannot be verified.
    private func reconcileVaultReceipts() {
        guard !checkedRecoveryMetadata else { return }
        recoverInterruptedTransfers()
        let finalized = Set(database.listAll().filter { !$0.isIncomplete }.map {
            URL(fileURLWithPath: metadataPath(for: $0)).lastPathComponent
        })
        let manager = FileManager.default
        let directory = URL(fileURLWithPath: vaultPath)
        guard let names = try? manager.contentsOfDirectory(atPath: vaultPath) else { return }
        for name in names where name.hasSuffix(".meta.json") && !finalized.contains(name) {
            let metadata = directory.appendingPathComponent(name)
            let fd = open(metadata.path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { continue }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close() }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_size > 0, info.st_size <= 65536,
                  let data = try? handle.read(upToCount: 65537), data.count == Int(info.st_size),
                  let record = try? JSONDecoder().decode(QuarantineRecord.self, from: data) else { continue }
            let pending = database.get(id: record.id)
            if let pending {
                // The receipt can reach disk just before the final index commit. Only
                // the completed receipt for this exact reservation can finish that commit.
                guard pending.isIncomplete, !record.isIncomplete, pending.describesSameItem(as: record) else { continue }
            }
            let hash = record.hash.lowercased()
            guard hash.utf8.count == 64, hash.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  name == "\(hash)-\(record.id.uuidString).meta.json" || name == "\(hash).meta.json",
                  record.originalPath.hasPrefix("/"),
                  record.quarantinedPath == metadata.deletingPathExtension().deletingPathExtension()
                      .appendingPathExtension("quarantine").path else { continue }
            var vaultStat = stat()
            guard lstat(record.quarantinedPath, &vaultStat) == 0, vaultStat.st_mode & S_IFMT == S_IFREG else { continue }
            let verified = !record.isIncomplete && verifiedLockedFile(path: record.quarantinedPath, initial: vaultStat, hash: hash)
            if pending != nil && !verified { continue }
            do { try database.insert(record: verified ? record : record.markingIncomplete()) }
            catch { Self.logger.error("Could not rebuild the quarantine index"); return }
        }
        checkedRecoveryMetadata = true
    }

    private func verifiedLockedFile(path: String, initial: stat, hash: String) -> Bool {
        guard initial.st_mode & 0o7777 == 0 else { return false }
        let fd = openVaultForRecovery(path)
        guard fd >= 0 else { return false }
        defer { close(fd) }
        let identity = FileIdentity(stat: initial)
        var actual = stat()
        return fstat(fd, &actual) == 0 && actual.st_mode == initial.st_mode
            && FileIdentity(stat: actual) == identity && sha256(fileDescriptor: fd) == hash
            && lstat(path, &actual) == 0 && actual.st_mode == initial.st_mode
            && FileIdentity(stat: actual) == identity
    }

    // MARK: - Public API

    /// Moves `filePath` to the vault and records a `QuarantineRecord`.
    ///
    /// - Returns: The record on success or a typed failure preserving the
    ///   underlying errno/NSError evidence. A failed quarantine never deletes
    ///   the original file.
    @discardableResult
    func quarantine(
        filePath:    String,
        hash:        String,
        threatName:  String,
        severity:    String,
        processPath: String,
        pid:         Int32
    ) -> Result<QuarantineRecord, QuarantineFailure> {
        let fm = FileManager.default
        let normalizedHash = hash.lowercased()
        guard normalizedHash.count == 64,
              normalizedHash.allSatisfy({ character in character.isHexDigit }) else {
            Self.logger.error("Quarantine refused because the SHA-256 hash is invalid")
            return .failure(failure(.other, code: Int(EINVAL), path: filePath))
        }
        guard let canonicalOriginalPath = canonicalOriginalPath(for: filePath),
              fm.fileExists(atPath: canonicalOriginalPath) else {
            Self.logger.warning("Quarantine skipped — file no longer exists: \(filePath)")
            return .failure(failure(.fileGone, code: Int(ENOENT), path: filePath))
        }
        if let sourceVolume = volumeInfo(canonicalOriginalPath), sourceVolume.isReadOnly {
            Self.logger.notice("Quarantine refused before move because the source volume is read-only")
            return .failure(QuarantineFailure(
                reason: .readOnlyVolume,
                errorDomain: NSPOSIXErrorDomain,
                errorCode: Int(EROFS),
                volumeName: sourceVolume.name
            ))
        }

        let sourceFD = open(canonicalOriginalPath, O_RDONLY | O_NOFOLLOW)
        guard sourceFD >= 0 else {
            Self.logger.warning("Quarantine refused because the selected item could not be opened safely")
            return .failure(failureForCurrentErrno(path: canonicalOriginalPath))
        }
        defer { close(sourceFD) }

        var originalStat = stat()
        guard fstat(sourceFD, &originalStat) == 0 else {
            Self.logger.warning("Quarantine refused because the opened file could not be inspected")
            return .failure(failureForCurrentErrno(path: canonicalOriginalPath))
        }
        guard originalStat.st_mode & S_IFMT == S_IFREG else {
            Self.logger.warning("Quarantine refused because the reviewed path is no longer a regular file")
            return .failure(failure(.fileChanged, code: Int(EINVAL), path: canonicalOriginalPath))
        }
        guard let openedHash = sha256(fileDescriptor: sourceFD) else {
            Self.logger.warning("Quarantine refused because the reviewed file could not be hashed")
            return .failure(failureForCurrentErrno(path: canonicalOriginalPath))
        }
        let reviewedIdentity = FileIdentity(stat: originalStat)
        var pathStat = stat()
        guard lstat(canonicalOriginalPath, &pathStat) == 0 else {
            Self.logger.warning("Quarantine refused because the reviewed path could not be inspected")
            return .failure(failureForCurrentErrno(path: canonicalOriginalPath))
        }
        guard QuarantineMovePolicy.matchesReviewedFile(
                  reviewedIdentity: reviewedIdentity,
                  reviewedHash: normalizedHash,
                  currentIdentity: FileIdentity(stat: pathStat),
                  currentHash: openedHash
              ) else {
            Self.logger.warning("Quarantine refused because the file changed after review")
            return .failure(failure(.fileChanged, code: Int(ESTALE), path: canonicalOriginalPath))
        }

        let recordID = UUID()
        let vaultName = "\(normalizedHash)-\(recordID.uuidString)"
        let quarantinedPath = (vaultPath as NSString).appendingPathComponent("\(vaultName).quarantine")
        let metaPath = (vaultPath as NSString).appendingPathComponent("\(vaultName).meta.json")

        let record = QuarantineRecord(
            id:               recordID,
            originalPath:     canonicalOriginalPath,
            quarantinedPath:  quarantinedPath,
            hash:             normalizedHash,
            threatName:       threatName,
            severity:         severity,
            quarantinedAt:    Date(),
            processPath:      processPath,
            pid:              pid,
            originalOwnerID:  originalStat.st_uid,
            originalGroupID:  originalStat.st_gid,
            originalPermissions: UInt16(originalStat.st_mode & 0o7777)
        )

        vaultLock.lock()
        defer { vaultLock.unlock() }
        var contentChangedAfterReview = false
        var lockedReviewedFile = false
        do {
            // Every record receives a unique vault path, so identical files never
            // overwrite earlier evidence or share a stale database reference.
            let pending = record.markingIncomplete()
            try database.insert(record: pending)
            try JSONEncoder().encode(pending).write(to: URL(fileURLWithPath: metaPath), options: .atomic)
            do {
                try moveItem(canonicalOriginalPath, quarantinedPath)
            } catch {
                if (error as NSError).domain == NSPOSIXErrorDomain,
                   (error as NSError).code == Int(EXDEV) {
                    return quarantineAcrossVolumes(record: record, sourceFD: sourceFD,
                                                   reviewed: originalStat)
                }
                throw error
            }

            // The path can be replaced between scan and move. Bind the move to
            // the file opened above, then verify its identity at the vault
            // destination before accepting it as quarantined. Re-hashing the
            // still-open source descriptor would only hash the reviewed inode
            // again and cannot establish what the pathname move selected.
            var quarantinedStat = stat()
            guard lstat(quarantinedPath, &quarantinedStat) == 0,
                  reviewedIdentity == FileIdentity(stat: quarantinedStat) else {
                onReviewedFileSwap?(canonicalOriginalPath)
                throw CocoaError(.fileWriteFileExists)
            }
            try afterMove(quarantinedPath)
            let quarantinedFD = open(quarantinedPath, O_RDONLY | O_NOFOLLOW)
            guard quarantinedFD >= 0 else {
                throw CocoaError(.fileReadNoPermission)
            }
            let quarantinedHash = sha256(fileDescriptor: quarantinedFD)
            close(quarantinedFD)
            guard quarantinedHash == normalizedHash else {
                contentChangedAfterReview = true
                onReviewedFileSwap?(canonicalOriginalPath)
                throw CocoaError(.fileReadCorruptFile)
            }

            guard fchmod(sourceFD, 0) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            lockedReviewedFile = true

            // Write companion metadata (allows restore even if DB is lost)
            let metaData = try JSONEncoder().encode(record)
            try metaData.write(to: URL(fileURLWithPath: metaPath), options: .atomic)

            try database.insert(record: record)
            // Only the committed vault item loses its original extended attributes.
            stripXattrs(path: quarantinedPath)

            Self.logger.info("Quarantined '\(filePath)' → .\(vaultName).quarantine. (threat: \(threatName))")
            return .success(record)

        } catch {
            let typedFailure = contentChangedAfterReview
                ? failure(.fileChanged, code: Int(ESTALE), path: canonicalOriginalPath)
                : failure(from: error, path: canonicalOriginalPath)
            Self.logger.error("Quarantine failed for '\(filePath)': \(error.localizedDescription, privacy: .public) [\(typedFailure.errorDomain, privacy: .public):\(typedFailure.errorCode)]")
            // Quarantine is fail-safe: if the move succeeded but a later vault step
            // failed, put the original back whenever possible. Never delete it.
            if fm.fileExists(atPath: quarantinedPath) {
                var currentOriginalStat = stat()
                if lstat(canonicalOriginalPath, &currentOriginalStat) == 0,
                   reviewedIdentity.device == Int64(currentOriginalStat.st_dev),
                   reviewedIdentity.inode == UInt64(currentOriginalStat.st_ino) {
                    do {
                        try fm.removeItem(atPath: quarantinedPath)
                        Self.logger.notice("Removed incomplete vault copy after quarantine failure")
                    } catch {
                        Self.logger.error("Could not remove incomplete vault copy: \(error.localizedDescription, privacy: .public)")
                    }
                } else if fm.fileExists(atPath: canonicalOriginalPath) {
                    let incompleteRecord = record.markingIncomplete()
                    do {
                        try fm.setAttributes([.posixPermissions: 0o000], ofItemAtPath: quarantinedPath)
                        let metaData = try JSONEncoder().encode(incompleteRecord)
                        try metaData.write(to: URL(fileURLWithPath: metaPath), options: .atomic)
                        try database.insert(record: incompleteRecord)
                        Self.logger.error("Preserved incomplete quarantine record \(record.id, privacy: .public) because the original path now identifies a different file")
                    } catch {
                        Self.logger.error("Could not persist incomplete quarantine record \(record.id, privacy: .public): \(error.localizedDescription, privacy: .public)")
                    }
                } else {
                    if renamex_np(quarantinedPath, canonicalOriginalPath, UInt32(RENAME_EXCL)) == 0 {
                        // Restore only the original opened inode, never the current path occupant.
                        if lockedReviewedFile {
                            // A write can clear set-id bits. Rollback must never re-grant them.
                            let mode = QuarantineRestorePolicy.restoredPermissions(record.originalPermissions)
                            if fchmod(sourceFD, mode_t(mode)) != 0 {
                                Self.logger.error("Could not restore original file permissions after rollback")
                            }
                        }
                    } else {
                        Self.logger.error("Rollback could not return the file. Its recovery record is retained")
                    }
                }
            }
            if !fm.fileExists(atPath: quarantinedPath) {
                removeRecordMetadata(record)
            }
            return .failure(typedFailure)
        }
    }

    /// Creates a verified locked copy in the private vault. This prepares bytes
    /// only. The source transaction must commit separately before containment
    /// can be reported. It deliberately never removes or modifies the source.
    func prepareVerifiedVaultCopy(sourceFD: Int32, expectedHash: String, destination: String) throws {
        let root = URL(fileURLWithPath: vaultPath).standardizedFileURL.path
        let target = URL(fileURLWithPath: destination).standardizedFileURL
        guard target.deletingLastPathComponent().path == root,
              expectedHash.count == 64,
              expectedHash.allSatisfy({ $0.isHexDigit }) else {
            throw POSIXError(.EINVAL)
        }
        var sourceStat = stat()
        guard fstat(sourceFD, &sourceStat) == 0,
              sourceStat.st_mode & S_IFMT == S_IFREG,
              lseek(sourceFD, 0, SEEK_SET) >= 0 else {
            throw POSIXError(.EINVAL)
        }
        let fd = open(destination, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        var committed = false
        defer {
            close(fd)
            if !committed { _ = unlink(destination) }
            _ = lseek(sourceFD, 0, SEEK_SET)
        }
        var buffer = [UInt8](repeating: 0, count: 1024 * 1024)
        while true {
            let count = read(sourceFD, &buffer, buffer.count)
            if count == 0 { break }
            if count < 0 && errno == EINTR { continue }
            guard count > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            try buffer.withUnsafeBytes { bytes in
                var offset = 0
                while offset < count {
                    let written = write(fd, bytes.baseAddress!.advanced(by: offset), count - offset)
                    if written < 0 && errno == EINTR { continue }
                    guard written > 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
                    offset += written
                }
            }
        }
        guard sha256(fileDescriptor: fd) == expectedHash.lowercased() else {
            throw POSIXError(.ESTALE)
        }
        guard fchmod(fd, 0) == 0, fsync(fd) == 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }
        committed = true
    }

    private struct TransferReceipt: Codable {
        let record: QuarantineRecord
        let sourceDevice: Int64
        let sourceInode: UInt64
        let stagingDirectory: String
    }

    /// Copy and reserve recovery evidence before isolating the source. The private
    /// source-volume directory prevents pathname substitution during removal.
    private func quarantineAcrossVolumes(
        record: QuarantineRecord, sourceFD: Int32, reviewed: stat
    ) -> Result<QuarantineRecord, QuarantineFailure> {
        let receiptPath = (vaultPath as NSString).appendingPathComponent(record.id.uuidString + ".transfer.json")
        let parent = (record.originalPath as NSString).deletingLastPathComponent
        let stage = (parent as NSString).appendingPathComponent(".nick-transfer-" + record.id.uuidString)
        let parentFD = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard parentFD >= 0 else { return .failure(failureForCurrentErrno(path: record.originalPath)) }
        defer { close(parentFD) }
        var stageFD: Int32 = -1
        var isolated = false
        var removed = false
        defer { if stageFD >= 0 { close(stageFD) } }
        do {
            try prepareVerifiedVaultCopy(sourceFD: sourceFD, expectedHash: record.hash,
                                         destination: record.quarantinedPath)
            let receipt = TransferReceipt(record: record.markingIncomplete(), sourceDevice: Int64(reviewed.st_dev),
                                          sourceInode: UInt64(reviewed.st_ino), stagingDirectory: stage)
            try writeSyncedReceipt(try JSONEncoder().encode(receipt), path: receiptPath)
            guard mkdir(stage, 0o700) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            stageFD = open(stage, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            guard stageFD >= 0 else { throw POSIXError(.EACCES) }
            var directory = stat()
            guard fstat(stageFD, &directory) == 0, directory.st_uid == geteuid(),
                  directory.st_mode & 0o7777 == 0o700 else { throw POSIXError(.EACCES) }
            guard renameatx_np(AT_FDCWD, record.originalPath, stageFD, "source", UInt32(RENAME_EXCL)) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            isolated = true
            try afterMove(record.quarantinedPath)
            var current = stat()
            guard fstatat(stageFD, "source", &current, AT_SYMLINK_NOFOLLOW) == 0,
                  FileIdentity(stat: current) == FileIdentity(stat: reviewed),
                  sha256(fileDescriptor: sourceFD) == record.hash.lowercased() else {
                throw POSIXError(.ESTALE)
            }
            guard fchmod(sourceFD, 0) == 0, fsync(sourceFD) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            guard fsync(stageFD) == 0, fsync(parentFD) == 0 else { throw POSIXError(.EIO) }
            // A complete verified copy and pending receipt already exist.
            // Never report containment before the isolated original is removed.
            guard unlinkat(stageFD, "source", 0) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
            removed = true
            guard fsync(stageFD) == 0, fsync(parentFD) == 0 else { throw POSIXError(.EIO) }
            try writeSyncedReceipt(try JSONEncoder().encode(record), path: metadataPath(for: record))
            try database.insert(record: record)
            _ = unlink(receiptPath)
            _ = rmdir(stage)
            return .success(record)
        } catch {
            if isolated && !removed {
                // Roll back only into an unoccupied name. A replacement is never touched.
                if renameatx_np(stageFD, "source", AT_FDCWD, record.originalPath, UInt32(RENAME_EXCL)) == 0 {
                    let mode = QuarantineRestorePolicy.restoredPermissions(record.originalPermissions)
                    _ = fchmod(sourceFD, mode_t(mode))
                    _ = rmdir(stage)
                }
            } else if !isolated {
                _ = rmdir(stage)
            }
            // Preserve copy, receipt and pending DB row. Startup must treat this
            // as incomplete until the source-volume transaction is reconciled.
            checkedRecoveryMetadata = false
            return .failure(failure(from: error, path: record.originalPath))
        }
    }

    /// Recovery only rolls back isolation. It never deletes an external source
    /// after a restart or overwrites an occupied original path.
    private func recoverInterruptedTransfers() {
        guard let names = try? FileManager.default.contentsOfDirectory(atPath: vaultPath) else { return }
        for name in names where name.hasSuffix(".transfer.json") {
            let path = (vaultPath as NSString).appendingPathComponent(name)
            let fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
            guard fd >= 0 else { continue }
            let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
            defer { try? handle.close() }
            var info = stat()
            guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
                  info.st_size > 0, info.st_size < 65536,
                  let bytes = try? handle.read(upToCount: 65536),
                  let receipt = try? JSONDecoder().decode(TransferReceipt.self, from: bytes) else { continue }
            let record = receipt.record
            let expectedStage = ((record.originalPath as NSString).deletingLastPathComponent as NSString)
                .appendingPathComponent(".nick-transfer-" + record.id.uuidString)
            guard name == record.id.uuidString + ".transfer.json",
                  receipt.stagingDirectory == expectedStage,
                  record.quarantinedPath == (vaultPath as NSString).appendingPathComponent(
                    record.hash.lowercased() + "-" + record.id.uuidString + ".quarantine")
            else { continue }
            let directoryFD = open(receipt.stagingDirectory, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
            if directoryFD >= 0 {
                defer { close(directoryFD) }
                var directory = stat()
                var staged = stat()
                if fstat(directoryFD, &directory) == 0, directory.st_uid == geteuid(),
                   directory.st_mode & 0o7777 == 0o700,
                   fstatat(directoryFD, "source", &staged, AT_SYMLINK_NOFOLLOW) == 0,
                   staged.st_mode & S_IFMT == S_IFREG,
                   Int64(staged.st_dev) == receipt.sourceDevice,
                   UInt64(staged.st_ino) == receipt.sourceInode {
                    let sourceFD = openat(directoryFD, "source", O_RDONLY | O_NOFOLLOW)
                    if sourceFD >= 0 {
                        defer { close(sourceFD) }
                        if renameatx_np(directoryFD, "source", AT_FDCWD, record.originalPath, UInt32(RENAME_EXCL)) == 0 {
                            _ = fchmod(sourceFD, mode_t(QuarantineRestorePolicy.restoredPermissions(record.originalPermissions)))
                            _ = rmdir(receipt.stagingDirectory)
                        }
                    }
                }
            }
            try? database.insert(record: record.markingIncomplete())
        }
    }

    private func writeSyncedReceipt(_ data: Data, path: String) throws {
        try data.write(to: URL(fileURLWithPath: path), options: .atomic)
        let fd = open(path, O_RDONLY | O_NOFOLLOW)
        guard fd >= 0 else { throw POSIXError(.EIO) }
        defer { close(fd) }
        guard fsync(fd) == 0 else { throw POSIXError(.EIO) }
        let parentFD = open((path as NSString).deletingLastPathComponent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard parentFD >= 0 else { throw POSIXError(.EIO) }
        defer { close(parentFD) }
        guard fsync(parentFD) == 0 else { throw POSIXError(.EIO) }
    }

    private func failureForCurrentErrno(path: String) -> QuarantineFailure {
        failure(reason(forPOSIXCode: errno), code: Int(errno), path: path)
    }

    private func failure(from error: Error, path: String) -> QuarantineFailure {
        let nsError = error as NSError
        let errors = errorChain(nsError)
        if let posix = errors.first(where: { $0.domain == NSPOSIXErrorDomain }) {
            if posix.code == Int(EXDEV) {
                return QuarantineFailure(reason: .other, errorDomain: posix.domain, errorCode: posix.code,
                                         message: "Quarantine requires a file on the vault’s volume. The file remains on its original volume.")
            }
            return failure(reason(forPOSIXCode: Int32(posix.code)), domain: posix.domain, code: posix.code, path: path)
        }
        let reason: QuarantineFailureReason
        switch CocoaError.Code(rawValue: nsError.code) {
        case .fileWriteVolumeReadOnly: reason = .readOnlyVolume
        case .fileNoSuchFile: reason = .fileGone
        case .fileWriteNoPermission, .fileReadNoPermission: reason = .permissionDenied
        case .fileLocking, .fileWriteInapplicableStringEncoding: reason = .inUse
        default: reason = .other
        }
        return failure(reason, domain: nsError.domain, code: nsError.code, path: path)
    }

    private func errorChain(_ error: NSError) -> [NSError] {
        var result = [error]
        var current = error
        while let underlying = current.userInfo[NSUnderlyingErrorKey] as? NSError {
            result.append(underlying)
            current = underlying
        }
        return result
    }

    private func reason(forPOSIXCode code: Int32) -> QuarantineFailureReason {
        switch code {
        case EROFS: .readOnlyVolume
        case EPERM, EACCES: .permissionDenied
        case ENOENT: .fileGone
        case EBUSY, ETXTBSY: .inUse
        default: .other
        }
    }

    private func failure(
        _ reason: QuarantineFailureReason,
        domain: String = NSPOSIXErrorDomain,
        code: Int,
        path: String
    ) -> QuarantineFailure {
        let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.volumeNameKey])
        return QuarantineFailure(
            reason: reason,
            errorDomain: domain,
            errorCode: code,
            volumeName: values?.volumeName
        )
    }

    private static func volumeInfo(path: String) -> QuarantineVolumeInfo? {
        var fileSystem = statfs()
        guard statfs(path, &fileSystem) == 0 else { return nil }
        let values = try? URL(fileURLWithPath: path).resourceValues(forKeys: [.volumeNameKey])
        return QuarantineVolumeInfo(
            isReadOnly: fileSystem.f_flags & UInt32(MNT_RDONLY) != 0,
            name: values?.volumeName
        )
    }

    private func sha256(fileDescriptor: Int32) -> String? {
        guard lseek(fileDescriptor, 0, SEEK_SET) >= 0 else { return nil }
        defer { _ = lseek(fileDescriptor, 0, SEEK_SET) }
        var hasher = SHA256()
        var buffer = [UInt8](repeating: 0, count: 1_024 * 1_024)
        while true {
            let count = read(fileDescriptor, &buffer, buffer.count)
            if count == 0 { break }
            guard count > 0 else { return nil }
            hasher.update(data: Data(buffer[0..<count]))
        }
        return hasher.finalize().map { String(format: "%02x", $0) }.joined()
    }

    /// Restores a quarantined file to its original path.
    ///
    /// - Returns: `true` on success.
    func restore(id: UUID) -> Bool {
        vaultLock.lock()
        defer { vaultLock.unlock() }
        reconcileVaultReceipts()
        guard let record = database.get(id: id), !record.isIncomplete else { return false }
        let fm = FileManager.default
        let vaultRoot = URL(fileURLWithPath: vaultPath).standardizedFileURL.path + "/"
        let source = URL(fileURLWithPath: record.quarantinedPath).standardizedFileURL.path
        let destination = QuarantineRestorePolicy.canonicalPathForLegacyRecord(
            record.originalPath
        )

        guard source.hasPrefix(vaultRoot),
              URL(fileURLWithPath: source).deletingLastPathComponent().path
                == URL(fileURLWithPath: vaultPath).standardizedFileURL.path,
              destination.hasPrefix("/"),
              !destination.hasPrefix("/System/"),
              !destination.hasPrefix("/usr/"),
              !fm.fileExists(atPath: destination) else {
            Self.logger.error("Restore refused because the source or destination is unsafe")
            return false
        }

        let sourceName = URL(fileURLWithPath: source).lastPathComponent
        let destinationName = URL(fileURLWithPath: destination).lastPathComponent
        let vaultFD = open(vaultPath, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard vaultFD >= 0 else { return false }
        defer { close(vaultFD) }

        let sourceFD = openat(vaultFD, sourceName, O_RDONLY | O_NOFOLLOW)
        guard sourceFD >= 0 else { return false }
        defer { close(sourceFD) }
        var sourceStat = stat()
        let sourceIsRegular = fstat(sourceFD, &sourceStat) == 0
            && sourceStat.st_mode & S_IFMT == S_IFREG
        let ownerID = record.originalOwnerID ?? sourceStat.st_uid
        let groupID = record.originalGroupID ?? sourceStat.st_gid
        guard sourceIsRegular,
              let destinationParentFD = openSafeDestinationParent(
                  for: destination,
                  ownerID: ownerID,
                  groupID: groupID
              ) else {
            Self.logger.error("Restore refused because a path component is not a real directory")
            return false
        }
        defer { close(destinationParentFD) }

        var existingDestination = stat()
        guard fstatat(
            destinationParentFD,
            destinationName,
            &existingDestination,
            AT_SYMLINK_NOFOLLOW
        ) != 0,
              errno == ENOENT else {
            Self.logger.error("Restore refused because the destination already exists")
            return false
        }

        // Prepare the opened vault inode, then publish it with one exclusive
        // rename. Every fallible metadata operation happens while the name is
        // still inside the private vault, so rollback never touches a user path.
        do {
            try beforeRestoreCommit()
            guard sha256(fileDescriptor: sourceFD) == record.hash.lowercased() else {
                throw CocoaError(.fileReadCorruptFile)
            }
            let quarantineValue = "0081;\(Int(Date().timeIntervalSince1970));Nick;"
            let xattrResult = quarantineValue.withCString { value in
                fsetxattr(sourceFD, "com.apple.quarantine", value, strlen(value), 0, 0)
            }
            guard xattrResult == 0 else { throw CocoaError(.fileWriteUnknown) }

            if sourceStat.st_uid != ownerID || sourceStat.st_gid != groupID {
                guard fchown(sourceFD, ownerID, groupID) == 0 else {
                    throw CocoaError(.fileWriteUnknown)
                }
            }
            let mode = mode_t(QuarantineRestorePolicy.restoredPermissions(record.originalPermissions))
            guard fchmod(sourceFD, mode) == 0 else { throw CocoaError(.fileWriteUnknown) }

            var current = stat()
            guard fstatat(vaultFD, sourceName, &current, AT_SYMLINK_NOFOLLOW) == 0,
                  FileIdentity(stat: current) == FileIdentity(stat: sourceStat) else {
                throw CocoaError(.fileReadCorruptFile)
            }
            guard renameatx_np(vaultFD, sourceName, destinationParentFD, destinationName, UInt32(RENAME_EXCL)) == 0 else {
                throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
            }
        } catch {
            if fchmod(sourceFD, 0) != 0 {
                Self.logger.fault("Could not relock the vault inode after a failed restore")
            }
            if sourceStat.st_uid != ownerID || sourceStat.st_gid != groupID {
                if fchown(sourceFD, sourceStat.st_uid, sourceStat.st_gid) != 0 {
                    Self.logger.fault("Could not restore the vault inode ownership")
                }
            }
            Self.logger.error("Restore failed: \(error.localizedDescription)")
            return false
        }

        removeRecordMetadata(record)
        Self.logger.info("Restored '\(record.originalPath)'")
        return true
    }

    /// Permanently deletes a quarantined file from the vault.
    ///
    /// - Returns: `true` on success.
    func deletePermanently(id: UUID) -> Bool {
        vaultLock.lock()
        defer { vaultLock.unlock() }
        reconcileVaultReceipts()
        guard let record = database.get(id: id) else { return false }
        let fm = FileManager.default

        do {
            if fm.fileExists(atPath: record.quarantinedPath) {
                // Need at least owner-write to delete. Missing vault files are
                // treated as already deleted and their stale record is cleared.
                try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: record.quarantinedPath)
                try fm.removeItem(atPath: record.quarantinedPath)
            }

            removeRecordMetadata(record)
            Self.logger.info("Permanently deleted quarantine entry \(id)")
            return true
        } catch {
            Self.logger.error("Permanent delete failed: \(error.localizedDescription)")
            return false
        }
    }

    /// Returns all quarantined records, newest first. Entries whose vault file
    /// no longer exists are reconciled out of the database so the UI never offers
    /// restore or delete actions that cannot succeed.
    func listQuarantined() -> [QuarantineRecord] {
        vaultLock.lock()
        defer { vaultLock.unlock() }
        reconcileVaultReceipts()
        let fm = FileManager.default
        return database.listAll().filter { record in
            guard fm.fileExists(atPath: record.quarantinedPath) else {
                removeRecordMetadata(record)
                return false
            }
            return true
        }
    }

    private func removeRecordMetadata(_ record: QuarantineRecord) {
        let metaPath = metadataPath(for: record)
        try? FileManager.default.removeItem(atPath: metaPath)
        database.delete(id: record.id)
    }

    // MARK: - Private Helpers

    private func metadataPath(for record: QuarantineRecord) -> String {
        URL(fileURLWithPath: record.quarantinedPath)
            .deletingPathExtension()
            .appendingPathExtension("meta.json")
            .path
    }

    /// Resolves the existing parent while leaving the final file component
    /// untouched. This stores `/private/tmp`, `/private/var`, and `/private/etc`
    /// rather than their public symlink aliases on macOS.
    private func canonicalOriginalPath(for path: String) -> String? {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL
        let parent = standardized.deletingLastPathComponent().path
        guard let resolvedParent = realpath(parent, nil) else { return nil }
        defer { free(resolvedParent) }
        return URL(fileURLWithPath: String(cString: resolvedParent))
            .appendingPathComponent(standardized.lastPathComponent)
            .path
    }

    /// Creates missing destination folders one component at a time and refuses
    /// any existing symbolic link. This prevents a restore path from being
    /// redirected outside the location recorded when the file was quarantined.
    private func openSafeDestinationParent(
        for destination: String,
        ownerID: uid_t,
        groupID: gid_t
    ) -> Int32? {
        let parent = URL(fileURLWithPath: destination).deletingLastPathComponent().path
        let components = URL(fileURLWithPath: parent).pathComponents
        var directoryFD = open("/", O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
        guard directoryFD >= 0 else { return nil }

        for component in components where component != "/" {
            var childFD = openat(
                directoryFD,
                component,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW
            )
            let openError = errno
            if childFD < 0, openError == ENOENT {
                guard mkdirat(directoryFD, component, 0o755) == 0 else {
                    close(directoryFD)
                    return nil
                }
                childFD = openat(
                    directoryFD,
                    component,
                    O_RDONLY | O_DIRECTORY | O_NOFOLLOW
                )
                var createdDirectoryStat = stat()
                let ownershipMatches = childFD >= 0
                    && fstat(childFD, &createdDirectoryStat) == 0
                    && createdDirectoryStat.st_uid == ownerID
                    && createdDirectoryStat.st_gid == groupID
                let requestedOwner = createdDirectoryStat.st_uid == ownerID
                    ? uid_t.max
                    : ownerID
                let requestedGroup = createdDirectoryStat.st_gid == groupID
                    ? gid_t.max
                    : groupID
                let ownershipReady = ownershipMatches
                    || (childFD >= 0 && fchown(childFD, requestedOwner, requestedGroup) == 0)
                guard childFD >= 0,
                      ownershipReady else {
                    if childFD >= 0 { close(childFD) }
                    _ = unlinkat(directoryFD, component, AT_REMOVEDIR)
                    close(directoryFD)
                    return nil
                }
            }
            guard childFD >= 0 else {
                close(directoryFD)
                return nil
            }
            close(directoryFD)
            directoryFD = childFD
        }
        return directoryFD
    }

    /// Strips every extended attribute from the file at `path` using BSD `removexattr(2)`.
    private func stripXattrs(path: String) {
        // First pass: measure the total name-list size
        let size = listxattr(path, nil, 0, XATTR_NOFOLLOW)
        guard size > 0 else { return }

        var buffer = [CChar](repeating: 0, count: size)
        guard listxattr(path, &buffer, size, XATTR_NOFOLLOW) > 0 else { return }

        // The list is a sequence of NUL-terminated C strings
        var offset = 0
        while offset < size {
            let namePtr = buffer.withUnsafeBufferPointer { $0.baseAddress! + offset }
            let name    = String(cString: namePtr)
            removexattr(path, name, XATTR_NOFOLLOW)
            offset += name.utf8.count + 1
        }
    }
}
