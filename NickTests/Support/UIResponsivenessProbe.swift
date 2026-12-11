import Foundation

/// Test-only watchdog. Its timer/state live on an independent serial queue;
/// a stalled main queue cannot prevent a failure report. Only one ping may wait.
final class UIResponsivenessProbe: @unchecked Sendable {
    struct State: Sendable {
        var visible: Bool
        var expectedContent: Bool
        var acceptsInput: Bool
        var usable: Bool { visible && expectedContent && acceptsInput }
    }
    struct Limits: Sendable {
        let openSeconds: TimeInterval
        let stallSeconds: TimeInterval
        let stableSeconds: TimeInterval
        let totalSeconds: TimeInterval
    }
    struct Report: Codable, Sendable {
        let route: String
        let passed: Bool
        let failure: String?
        let elapsedSeconds: TimeInterval
        let firstUsableSeconds: TimeInterval?
        let longestPingSeconds: TimeInterval
        let acknowledgedPings: Int
        let maximumOutstandingPings: Int
    }
    typealias Ping = @Sendable (@escaping @Sendable (State) -> Void) -> Void
    private let queue = DispatchQueue(label: "nick.tests.ui-watchdog")
    private let limits: Limits
    private let route: String
    private let ping: Ping
    private let completion: @Sendable (Report) -> Void
    private var timer: DispatchSourceTimer?
    private var started: TimeInterval?
    private var pendingSince: TimeInterval?
    private var firstUsable: TimeInterval?
    private var longestPing: TimeInterval = 0
    private var acknowledged = 0
    private var maximumOutstanding = 0
    private var finished = false

    init(route: String, limits: Limits, ping: @escaping Ping,
         completion: @escaping @Sendable (Report) -> Void) {
        precondition(limits.openSeconds > 0 && limits.stallSeconds > 0 && limits.stableSeconds > 0)
        precondition(limits.totalSeconds > limits.openSeconds + limits.stableSeconds)
        self.route = route
        self.limits = limits
        self.ping = ping
        self.completion = completion
    }

    func start() {
        queue.async { [self] in
            guard started == nil else { return }
            started = ProcessInfo.processInfo.systemUptime
            let source = DispatchSource.makeTimerSource(queue: queue)
            source.schedule(deadline: .now(), repeating: .milliseconds(10), leeway: .milliseconds(1))
            // Keep the probe alive only until its bounded completion deadline.
            source.setEventHandler { [self] in tick() }
            timer = source
            source.resume()
        }
    }

    private func tick() {
        guard !finished, let started else { return }
        let now = ProcessInfo.processInfo.systemUptime
        if let pendingSince, now - pendingSince > limits.stallSeconds {
            longestPing = max(longestPing, now - pendingSince)
            finish(failure: "main-thread-stall")
            return
        }
        if firstUsable == nil && now - started > limits.openSeconds {
            finish(failure: "opening-deadline")
            return
        }
        if now - started > limits.totalSeconds {
            finish(failure: "observation-deadline")
            return
        }
        guard pendingSince == nil else { return }
        pendingSince = now
        maximumOutstanding = 1
        ping { [weak self] state in
            guard let self else { return }
            self.queue.async { [self] in self.acknowledge(state) }
        }
    }

    private func acknowledge(_ state: State) {
        guard !finished, let pendingSince else { return }
        let now = ProcessInfo.processInfo.systemUptime
        longestPing = max(longestPing, now - pendingSince)
        self.pendingSince = nil
        acknowledged += 1
        // Do not let an acknowledgement arriving just after the budget hide a stall.
        if longestPing > limits.stallSeconds {
            finish(failure: "main-thread-stall")
        } else if firstUsable == nil, let started, now - started > limits.openSeconds {
            finish(failure: "opening-deadline")
        } else if state.usable {
            if firstUsable == nil { firstUsable = now }
            if let firstUsable, now - firstUsable >= limits.stableSeconds, acknowledged >= 3 {
                finish(failure: nil)
            }
        } else if firstUsable != nil {
            finish(failure: "window-became-unusable")
        }
    }

    private func finish(failure: String?) {
        guard !finished, let started else { return }
        finished = true
        timer?.cancel()
        timer = nil
        completion(Report(route: route, passed: failure == nil, failure: failure,
            elapsedSeconds: ProcessInfo.processInfo.systemUptime - started,
            firstUsableSeconds: firstUsable.map { $0 - started }, longestPingSeconds: longestPing,
            acknowledgedPings: acknowledged, maximumOutstandingPings: maximumOutstanding))
    }
}
