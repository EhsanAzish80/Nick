// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import EndpointSecurity
import Foundation
import os

// MARK: - EndpointSecurityClient

/// Thin Swift wrapper around the C-based Endpoint Security API.
///
/// Responsibilities:
/// - Create and own the `es_client_t` handle.
/// - Subscribe to (and unsubscribe from) event types.
/// - Mute its own process to prevent feedback loops.
/// - Forward raw `es_message_t` pointers to `ESEventHandler` for processing.
/// - Respond to AUTH events within the system-imposed deadline.
///
/// All calls to ES APIs are serialised on `queue`. Do not call `start()`,
/// `subscribe(to:)`, or `stop()` concurrently.
///
/// - Important: Missing an AUTH deadline can terminate the ES client. Never drop an
///   AUTH message — always call `respond(to:allow:)`.
final class EndpointSecurityClient {

    static let healthMetrics = ExtensionHealthMetrics()
    static let pendingAuth = PendingAuthDiagnostics()
    static let slowAuthResponses = SlowAuthResponseDiagnostics(nanosecondsPerTick: {
        var timebase = mach_timebase_info_data_t()
        guard mach_timebase_info(&timebase) == KERN_SUCCESS, timebase.denom != 0 else { return 0 }
        return Double(timebase.numer) / Double(timebase.denom)
    }())
    private static let callbackTimebase: Double = {
        var t = mach_timebase_info_data_t()
        guard mach_timebase_info(&t) == KERN_SUCCESS, t.denom != 0 else { return 0 }
        return Double(t.numer) / Double(t.denom)
    }()
    static let primaryCallbackTimings = FullCallbackTimingDiagnostics(nanosecondsPerTick: callbackTimebase)
    static let shellCallbackTimings = FullCallbackTimingDiagnostics(nanosecondsPerTick: callbackTimebase)
    private let callbackTimings: FullCallbackTimingDiagnostics
    static func diagnosticKey(_ message: UnsafePointer<es_message_t>) -> PendingAuthDiagnostics.Key {
        .init(address: UInt64(UInt(bitPattern: message)), machTime: message.pointee.mach_time)
    }

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick.NickExtension",
        category: "ESClient"
    )

    /// Serialises access to `client` and all ES API calls.
    private let queue = DispatchQueue(
        label: "com.ehsanazish.nick.NickExtension.esclient",
        qos: .userInteractive
    )

    private var client: OpaquePointer?
    private weak var eventHandler: ESEventHandler?

    // MARK: - Init

    /// - Parameter eventHandler: Receives every decoded ES message for dispatch.
    init(eventHandler: ESEventHandler, callbackTimings: FullCallbackTimingDiagnostics = EndpointSecurityClient.primaryCallbackTimings) {
        self.callbackTimings = callbackTimings
        self.eventHandler = eventHandler
    }

    // MARK: - Lifecycle

    /// Creates the ES client and mutes this process.
    ///
    /// - Returns: `true` on success; `false` if `es_new_client` fails (e.g.
    ///   missing entitlement, SIP enabled during dev).
    func start() -> Bool {
        var newClient: OpaquePointer?

        let result = es_new_client(&newClient) { [weak self] client, message in
            let callbackEnteredAt = mach_absolute_time()
            let timings = self?.callbackTimings
            var callbackThreadID: UInt64? = nil
#if NICK_PRIVATE_DIAGNOSTICS
            var observedThreadID: UInt64 = 0
            if timings != nil { _ = pthread_threadid_np(nil, &observedThreadID) }
            callbackThreadID = observedThreadID
#endif
            timings?.begin(event: message.pointee.event_type.rawValue,
                           auth: message.pointee.action_type == ES_ACTION_TYPE_AUTH,
                           message: message.pointee.mach_time, entry: callbackEnteredAt, threadID: callbackThreadID,
                           sequence: message.pointee.version >= 2 ? message.pointee.seq_num : nil)
            defer { timings?.finish(entry: callbackEnteredAt, end: mach_absolute_time()) }
            // This block runs on an ES-internal serial queue — keep it fast.
            autoreleasepool {
                if message.pointee.action_type == ES_ACTION_TYPE_AUTH {
                    Self.pendingAuth.received(Self.diagnosticKey(message), event: message.pointee.event_type.rawValue,
                                              deadline: message.pointee.deadline, callbackMachTime: callbackEnteredAt)
                }
                Self.healthMetrics.record(eventType: message.pointee.event_type)
                MuteManager.muteMeasuredProcessIfNeeded(
                    message.pointee.process.pointee,
                    eventType: message.pointee.event_type,
                    client: client
                )
                self?.eventHandler?.handle(message: message)
            }
        }

        guard result == ES_NEW_CLIENT_RESULT_SUCCESS, let newClient else {
            Self.logger.error("es_new_client failed: \(result.rawValue)")
            return false
        }

        client = newClient

        // Mute ourselves so monitoring our own process doesn't cause a loop.
        muteSelf(client: newClient)

        Self.logger.info("ES client created successfully")
        return true
    }

    /// Subscribes the client to the given ES event types.
    ///
    /// - Parameter events: Array of `es_event_type_t` values to subscribe to.
    /// - Returns: `true` if `es_subscribe` returns `ES_RETURN_SUCCESS`.
    func subscribe(to events: [es_event_type_t]) -> Bool {
        guard let client else {
            Self.logger.error("subscribe called before start()")
            return false
        }

        let result = es_subscribe(client, events, UInt32(events.count))
        guard result == ES_RETURN_SUCCESS else {
            Self.logger.error("es_subscribe failed: \(result.rawValue)")
            return false
        }

        Self.logger.info("Subscribed to \(events.count) ES event type(s)")
        return true
    }

    /// Responds to an AUTH event.
    ///
    /// - Parameters:
    ///   - message: The message pointer received in the `es_new_client` callback.
    ///   - allow: `true` to allow; `false` to deny.
    ///
    /// - Note: Calling this on a NOTIFY event is a no-op (guarded by action-type check).
    @discardableResult
    func respond(to message: UnsafePointer<es_message_t>, allow: Bool) -> Bool {
        respondResult(to: message, allow: allow) == ES_RESPOND_RESULT_SUCCESS
    }

    func respondResult(to message: UnsafePointer<es_message_t>, allow: Bool, isRetry: Bool = false) -> es_respond_result_t? {
        guard let client, message.pointee.action_type == ES_ACTION_TYPE_AUTH else { return nil }

        let diagnosticKey = Self.diagnosticKey(message)
        let responseContext = Self.pendingAuth.responseStarted(diagnosticKey, isRetry: isRetry)
        let missedDeadline = mach_absolute_time() >= message.pointee.deadline
        let ret: es_respond_result_t
        let responseAPIBeganAt: UInt64
        if message.pointee.event_type == ES_EVENT_TYPE_AUTH_OPEN {
            // AUTH_OPEN is the one authorization event that requires a flags
            // response. Responding with `es_respond_auth_result` returns
            // ES_RESPOND_RESULT_ERR_EVENT_TYPE, leaves the open suspended, and
            // eventually causes macOS to kill and respawn the extension.
            let authorizedFlags = allow
                ? UInt32(bitPattern: message.pointee.event.open.fflag)
                : 0
            responseAPIBeganAt = mach_absolute_time()
            ret = es_respond_flags_result(client, message, authorizedFlags, false)
        } else {
            let authResult: es_auth_result_t = allow ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY
            responseAPIBeganAt = mach_absolute_time()
            ret = es_respond_auth_result(client, message, authResult, false)
        }
        let completedAt = mach_absolute_time()
        callbackTimings.responseReturned(callbackEntry: responseContext?.callbackMachTime, returned: completedAt)
        Self.slowAuthResponses.record(event: message.pointee.event_type.rawValue, result: ret.rawValue,
                                      allowed: allow, message: message.pointee.mach_time,
                                      context: responseContext, apiStart: responseAPIBeganAt,
                                      returned: completedAt, deadline: message.pointee.deadline)
        Self.pendingAuth.responseReturned(diagnosticKey, accepted: ret == ES_RESPOND_RESULT_SUCCESS)
        Self.healthMetrics.recordAuthResponse(messageMachTime: message.pointee.mach_time, nowMachTime: completedAt)
        Self.healthMetrics.recordResponseResult(
            pastDeadline: missedDeadline || completedAt >= message.pointee.deadline,
            errorCode: ret == ES_RESPOND_RESULT_SUCCESS ? nil : ret.rawValue,
            eventType: message.pointee.event_type
        )
        if ret != ES_RESPOND_RESULT_SUCCESS {
            Self.logger.warning(
                "Endpoint Security response returned \(ret.rawValue) for event \(message.pointee.event_type.rawValue) — operation was not answered"
            )
        }
        return ret
    }

    /// Unsubscribes from all events and destroys the ES client.
    func stop() {
        guard let client else { return }
        es_unsubscribe_all(client)
        es_delete_client(client)
        self.client = nil
        Self.logger.info("ES client stopped")
    }

    // MARK: - Path Muting

    /// Mutes all events for paths that start with `prefix`.
    ///
    /// Call after `subscribe(to:)`. Events from muted paths are never delivered,
    /// reducing noise from trusted SIP-protected system directories.
    ///
    /// - Returns: `true` on success.
    @discardableResult
    func mutePathPrefix(_ prefix: String) -> Bool {
        guard let client else { return false }
        let result = es_mute_path(client, prefix, ES_MUTE_PATH_TYPE_PREFIX)
        if result != ES_RETURN_SUCCESS {
            Self.logger.warning("es_mute_path failed for '\(prefix)': \(result.rawValue)")
        }
        return result == ES_RETURN_SUCCESS
    }

    @discardableResult
    func muteTargetPrefix(_ prefix: String, events: [es_event_type_t]) -> Bool {
        guard let client else { return false }
        let result = events.withUnsafeBufferPointer { buffer in
            es_mute_path_events(
                client,
                prefix,
                ES_MUTE_PATH_TYPE_TARGET_PREFIX,
                buffer.baseAddress!,
                buffer.count
            )
        }
        if result != ES_RETURN_SUCCESS {
            Self.logger.warning("es_mute_path_events failed for '\(prefix)': \(result.rawValue)")
        }
        return result == ES_RETURN_SUCCESS
    }

    /// Turns this client into a narrow target-path allowlist. Keep this on a
    /// dedicated NOTIFY-only ES client: inversion affects every event handled
    /// by the client.
    func invertTargetMuting(literalPaths: [String], events: [es_event_type_t]) -> Bool {
        guard let client, !literalPaths.isEmpty, !events.isEmpty else { return false }
        guard es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS else { return false }
        for path in literalPaths {
            let result = events.withUnsafeBufferPointer { buffer in
                es_mute_path_events(
                    client, path, ES_MUTE_PATH_TYPE_TARGET_LITERAL,
                    buffer.baseAddress!, buffer.count
                )
            }
            guard result == ES_RETURN_SUCCESS else {
                Self.logger.error("Could not register inverted target path \(path, privacy: .private)")
                return false
            }
        }
        let result = es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH)
        if result != ES_RETURN_SUCCESS {
            Self.logger.error("Could not invert target-path muting: \(result.rawValue)")
        }
        return result == ES_RETURN_SUCCESS
    }

    // MARK: - Private Helpers

    private func muteSelf(client: OpaquePointer) {
        // Retrieve the current process's audit token via the task port.
        var token = audit_token_t()
        var info  = mach_task_basic_info()
        var count = mach_msg_type_number_t(MemoryLayout<mach_task_basic_info>.size / MemoryLayout<integer_t>.size)

        withUnsafeMutablePointer(to: &info) { infoPtr in
            infoPtr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { reboundPtr in
                _ = task_info(mach_task_self_, task_flavor_t(MACH_TASK_BASIC_INFO), reboundPtr, &count)
            }
        }

        // Obtain the audit token for the current process.
        // `mach_msg_type_number_t` sized correctly for `audit_token_t`.
        var tokenSize = mach_msg_type_number_t(
            MemoryLayout<audit_token_t>.size / MemoryLayout<natural_t>.size
        )
        withUnsafeMutablePointer(to: &token) { tokenPtr in
            tokenPtr.withMemoryRebound(to: natural_t.self, capacity: Int(tokenSize)) { reboundPtr in
                _ = task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), reboundPtr, &tokenSize)
            }
        }

        let ret = es_mute_process(client, &token)
        if ret != ES_RETURN_SUCCESS {
            Self.logger.warning("es_mute_process failed: \(ret.rawValue) — self-events may appear")
        }
    }
}

final class ExtensionHealthMetrics: @unchecked Sendable {
    private struct State {
        var startedAt = Date()
        var eventCounts: [String: UInt64] = [:]
        var authResponses = AuthResponseDiagnostics()
        var authHistogram = CumulativeLatencyHistogram()
        var credentialOpenEvaluations: UInt64 = 0
        var credentialOpenFindings: UInt64 = 0
        var nickProtectedPathMaintenance: UInt64 = 0
        var diskWriteCounts: [String: UInt64] = [:]
        var diskWriteBytes: [String: UInt64] = [:]
    }
    private let lock = NSLock()
    private var state = State()
    private let authLatencyWindow = AuthLatencyWindow(capacity: AuthLatencyWindow.productionCapacity)
    private let forkDescriptorLatencyWindow = AuthLatencyWindow(
        capacity: AuthLatencyWindow.productionCapacity
    )

    private static let machTimebase: mach_timebase_info_data_t? = {
        var timebase = mach_timebase_info_data_t()
        guard mach_timebase_info(&timebase) == KERN_SUCCESS, timebase.denom != 0 else { return nil }
        return timebase
    }()

    func record(eventType: es_event_type_t) {
        lock.withLock { state.eventCounts[Self.name(eventType), default: 0] += 1 }
    }

    func recordResponseResult(pastDeadline: Bool, errorCode: UInt32?, eventType: es_event_type_t) {
        lock.withLock {
            state.authResponses.record(pastDeadline: pastDeadline, errorCode: errorCode,
                                       event: Self.name(eventType), at: Date())
        }
    }

    func recordCredentialOpenEvaluation() {
        lock.withLock { state.credentialOpenEvaluations += 1 }
    }

    func recordCredentialOpenFinding() {
        lock.withLock { state.credentialOpenFindings += 1 }
    }

    func recordNickProtectedPathMaintenance() {
        lock.withLock { state.nickProtectedPathMaintenance += 1 }
    }

    /// Records the bytes Nick itself asked the filesystem to persist. Keeping
    /// this beside the other extension metrics makes write amplification
    /// attributable in an installed soak instead of inferred from file size.
    func recordDiskWrite(writer: String, bytes: Int) {
        guard bytes >= 0 else { return }
        lock.withLock {
            state.diskWriteCounts[writer, default: 0] += 1
            state.diskWriteBytes[writer, default: 0] += UInt64(bytes)
        }
    }

    func recordAuthResponse(messageMachTime: UInt64, nowMachTime: UInt64 = mach_absolute_time()) {
        guard nowMachTime >= messageMachTime, let timebase = Self.machTimebase else { return }
        let elapsed = nowMachTime - messageMachTime
        let nanoseconds = Double(elapsed) * Double(timebase.numer) / Double(timebase.denom)
        recordAuthResponseLatency(milliseconds: nanoseconds / 1_000_000)
    }

    func eventCountSnapshot() -> [String: UInt64] {
        lock.withLock { state.eventCounts }
    }

    func authLatencyDistribution() -> [String: Any] {
        lock.withLock { state.authHistogram.snapshot() }
    }

    func recordAuthResponseLatency(milliseconds: Double) {
        lock.withLock { state.authHistogram.record(milliseconds: milliseconds) }
        authLatencyWindow.record(milliseconds: milliseconds)
    }

    func recordForkDescriptorLookupLatency(milliseconds: Double) {
        forkDescriptorLatencyWindow.record(milliseconds: milliseconds)
    }

    func snapshot() -> (
        eventsPerSecond: [String: Double],
        deadlineMisses: UInt64,
        lastDeadlineMissAt: Date?,
        credentialOpenEvaluations: UInt64,
        credentialOpenFindings: UInt64,
        nickProtectedPathMaintenance: UInt64,
        authResponseP50Milliseconds: Double?,
        authResponseP99Milliseconds: Double?,
        forkDescriptorP99Milliseconds: Double?,
        diskWriteCounts: [String: UInt64],
        diskWriteBytes: [String: UInt64],
        diskWriteMeasurementSeconds: Double,
        projectedDiskBytesPerDay: [String: Double],
        responseDiagnostics: AuthResponseDiagnostics,
        authResponseMaximumMilliseconds: Double?,
        authResponseRetainedSampleCount: Int
    ) {
        let eventSnapshot = lock.withLock {
            let elapsed = max(Date().timeIntervalSince(state.startedAt), 1)
            let rates = state.eventCounts.mapValues { Double($0) / elapsed }
            return (
                rates,
                state.authResponses.lateResponseAttemptCount,
                state.authResponses.lastLateResponseAt,
                state.credentialOpenEvaluations,
                state.credentialOpenFindings,
                state.nickProtectedPathMaintenance,
                state.diskWriteCounts,
                state.diskWriteBytes,
                elapsed,
                state.authResponses
            )
        }
        let latencySnapshot = authLatencyWindow.snapshot()
        let forkLatencySnapshot = forkDescriptorLatencyWindow.snapshot()
        return (
            eventSnapshot.0,
            eventSnapshot.1,
            eventSnapshot.2,
            eventSnapshot.3,
            eventSnapshot.4,
            eventSnapshot.5,
            latencySnapshot.p50Milliseconds,
            latencySnapshot.p99Milliseconds,
            forkLatencySnapshot.p99Milliseconds,
            eventSnapshot.6,
            eventSnapshot.7,
            eventSnapshot.8,
            eventSnapshot.7.mapValues { Double($0) / eventSnapshot.8 * 86_400 },
            eventSnapshot.9,
            latencySnapshot.maximumObservedMilliseconds,
            latencySnapshot.sampleCount
        )
    }

    private static func name(_ type: es_event_type_t) -> String {
        switch type {
        case ES_EVENT_TYPE_AUTH_EXEC: return "auth_exec"
        case ES_EVENT_TYPE_AUTH_OPEN: return "auth_open"
        case ES_EVENT_TYPE_AUTH_MMAP: return "auth_mmap"
        case ES_EVENT_TYPE_AUTH_COPYFILE: return "auth_copyfile"
        case ES_EVENT_TYPE_AUTH_CREATE: return "auth_create"
        case ES_EVENT_TYPE_AUTH_RENAME: return "auth_rename"
        case ES_EVENT_TYPE_AUTH_UNLINK: return "auth_unlink"
        case ES_EVENT_TYPE_AUTH_SIGNAL: return "auth_signal"
        case ES_EVENT_TYPE_NOTIFY_CLOSE: return "notify_close"
        case ES_EVENT_TYPE_NOTIFY_WRITE: return "notify_write"
        case ES_EVENT_TYPE_NOTIFY_RENAME: return "notify_rename"
        case ES_EVENT_TYPE_NOTIFY_UNLINK: return "notify_unlink"
        case ES_EVENT_TYPE_NOTIFY_FORK: return "notify_fork"
        case ES_EVENT_TYPE_NOTIFY_EXIT: return "notify_exit"
        case ES_EVENT_TYPE_NOTIFY_SIGNAL: return "notify_signal"
        case ES_EVENT_TYPE_NOTIFY_MOUNT: return "notify_mount"
        case ES_EVENT_TYPE_NOTIFY_UNMOUNT: return "notify_unmount"
        case ES_EVENT_TYPE_NOTIFY_TCC_MODIFY: return "notify_tcc_modify"
        default: return "event_\(type.rawValue)"
        }
    }
}
