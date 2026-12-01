// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Darwin
import Foundation

/// A PID is only a lookup hint. The alert's exact kernel start time identifies the
/// process, and Darwin's audit token binds the signal atomically to the verified image.
struct ManualProcessTarget: Equatable {
    let instance: ProcessInstanceIdentity
    let path: String
    let name: String

    init?(_ process: NickProcessInfo?) {
        guard let process, let instance = process.instance,
              process.pid > 1, process.pid != getpid(), instance.pid == process.pid,
              instance.startSeconds > 0, instance.startMicroseconds < 1_000_000,
              process.path.hasPrefix("/") else { return nil }
        self.instance = instance
        path = process.path
        name = process.name
    }

    struct LiveInstance {
        let instance: ProcessInstanceIdentity
        let path: String
        let token: audit_token_t

        static func read(pid: Int32) -> Self? {
            // A name port allows task identity inspection without attaching a debugger.
            var port = mach_port_name_t(MACH_PORT_NULL)
            guard task_name_for_pid(mach_task_self_, pid, &port) == KERN_SUCCESS else { return nil }
            defer { mach_port_deallocate(mach_task_self_, port) }
            var token = audit_token_t()
            var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size)
            let expectedCount = count
            let result = withUnsafeMutablePointer(to: &token) { pointer in
                pointer.withMemoryRebound(to: natural_t.self, capacity: Int(expectedCount)) {
                    task_info(port, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
                }
            }
            guard result == KERN_SUCCESS, count == expectedCount, token.val.5 == UInt32(pid),
                  token.val.7 != 0, let snapshot = ProcessInstanceIdentity.capture(pid: pid) else { return nil }

            // Resolve the path using the token too; a reused PID or intervening
            // exec cannot supply a path from a different image.
            var buffer = [CChar](repeating: 0, count: 4096)
            guard proc_pidpath_audittoken(&token, &buffer, UInt32(buffer.count)) > 0 else { return nil }
            return Self(instance: ProcessInstanceIdentity(pid: pid, startSeconds: snapshot.startSeconds,
                                                         startMicroseconds: snapshot.startMicroseconds,
                                                         pidVersion: Int32(bitPattern: token.val.7)),
                        path: buffer.withUnsafeBytes { String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self) },
                        token: token)
        }
    }

    enum Result: Equatable {
        case requested, unavailable, denied
    }

    /// The second attempt is optional. Each one acquires a fresh token; escalation
    /// must still match the image that received the first signal.
    @MainActor
    func request(escalate: Bool,
                 lookup: (Int32) -> LiveInstance? = LiveInstance.read,
                 send: (audit_token_t, Int32) -> Int32 = { token, signal in
                     var token = token
                     return proc_signal_with_audittoken(&token, signal)
                 },
                 wait: () async throws -> Void = { try await Task.sleep(for: .milliseconds(800)) }) async -> Result {
        func verifiedInstance() -> LiveInstance? {
            guard let live = lookup(instance.pid), live.instance.pidVersion != 0,
                  path == live.path,
                  RansomwareTerminationPolicy.maySignalKill(expected: instance, current: live.instance) else { return nil }
            return live
        }

        guard let original = verifiedInstance() else { return .unavailable }
        let firstResult = send(original.token, SIGTERM)
        guard firstResult == 0 else { return firstResult == ESRCH ? .unavailable : .denied }
        guard escalate else { return .requested }
        do { try await wait() } catch { return .requested }
        guard !Task.isCancelled, let remaining = verifiedInstance(),
              remaining.instance.pidVersion == original.instance.pidVersion else { return .requested }
        let lastResult = send(remaining.token, SIGKILL)
        return lastResult == 0 || lastResult == ESRCH ? .requested : .denied
    }
}
