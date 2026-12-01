// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Darwin
import Foundation

/// Runs a local tool with bounded stdout. A command's diagnostics never enter its parsed output.
enum ScanCommand {
    enum Failure: LocalizedError, Equatable {
        case timeout
        case outputLimit
        case unsuccessful(Int32)

        var errorDescription: String? {
            switch self {
            case .timeout: "The system command timed out."
            case .outputLimit: "The system command exceeded the output limit."
            case .unsuccessful(let status): "The system command failed (status \(status))."
            }
        }
    }

    static func run(
        _ path: String, arguments: [String],
        timeout: Duration = .seconds(15), maximumBytes: Int = 8 * 1_024 * 1_024
    ) async throws -> String {
        try Task.checkCancellation()
        let deadline = ContinuousClock.now.advanced(by: timeout)
        let pipe = Pipe()
        let inputFD = pipe.fileHandleForReading.fileDescriptor
        try checkResult(fcntl(inputFD, F_SETFL, O_NONBLOCK) == -1 ? errno : 0)
        let pid = try spawn(path, arguments: arguments, stdout: pipe.fileHandleForWriting.fileDescriptor)
        var reaped = false
        defer {
            if !reaped {
                // We exclusively own waitpid for this child. Its PID cannot be recycled until reaped.
                _ = Darwin.kill(pid, SIGKILL)
                DispatchQueue.global(qos: .utility).async {
                    while waitpid(pid, nil, 0) == -1 && errno == EINTR {}
                }
            }
            try? pipe.fileHandleForReading.close()
        }
        try pipe.fileHandleForWriting.close()

        var output = Data()
        var buffer = [UInt8](repeating: 0, count: 64 * 1_024)
        var status: Int32 = 0
        while true {
            try Task.checkCancellation()
            guard ContinuousClock.now < deadline else { throw Failure.timeout }
            let count = read(inputFD, &buffer, buffer.count)
            if count > 0 {
                guard count <= maximumBytes - output.count else { throw Failure.outputLimit }
                output.append(buffer, count: count)
                continue
            }
            if count < 0 {
                if errno == EINTR { continue }
                if errno != EAGAIN { throw POSIXError(code: errno) }
            }
            if reaped { break }
            let finished = waitpid(pid, &status, WNOHANG)
            if finished == pid {
                reaped = true
                continue  // The last write can race our read. Drain once more after the child exits.
            }
            if finished < 0 && errno != EINTR {
                let code = errno
                if code == ECHILD { reaped = true }
                throw POSIXError(code: code)
            }
            try await Task.sleep(for: .milliseconds(10))
        }
        guard status == 0 else {
            let signal = status & 0x7f
            throw Failure.unsuccessful(signal == 0 ? (status >> 8) & 0xff : 128 + signal)
        }
        return String(decoding: output, as: UTF8.self)
    }

    private static func spawn(_ path: String, arguments: [String], stdout: Int32) throws -> pid_t {
        var actions: posix_spawn_file_actions_t?
        try checkResult(posix_spawn_file_actions_init(&actions))
        defer { posix_spawn_file_actions_destroy(&actions) }
        try checkResult(posix_spawn_file_actions_adddup2(&actions, stdout, STDOUT_FILENO))
        try checkResult(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0))
        try checkResult(posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0))
        var attributes: posix_spawnattr_t?
        try checkResult(posix_spawnattr_init(&attributes))
        defer { posix_spawnattr_destroy(&attributes) }
        try checkResult(posix_spawnattr_setflags(&attributes, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)))

        var argv = ([path] + arguments).map { strdup($0) }
        defer { argv.forEach { free($0) } }
        guard argv.allSatisfy({ $0 != nil }) else { throw POSIXError(.ENOMEM) }
        argv.append(nil)
        var pid: pid_t = 0
        try checkResult(posix_spawn(&pid, path, &actions, &attributes, &argv, environ))
        return pid
    }

    private static func checkResult(_ code: Int32) throws {
        if code != 0 { throw POSIXError(code: code) }
    }
}

private extension POSIXError {
    init(code: Int32) { self.init(POSIXErrorCode(rawValue: code) ?? .EIO) }
}
