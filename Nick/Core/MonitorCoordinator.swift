// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import os

// MARK: - MonitorCoordinator

/// Owns the real-time signal pipeline that connects app-level monitors to the
/// deterministic correlation engine.
///
/// `MonitorCoordinator` starts each monitor, merges their `ThreatSignal` outputs,
/// feeds signals into `ThreatCorrelator`, logs alerts via `ThreatLogger`, and notifies
/// `SecurityEngine` so the UI stays current — all in a continuous async loop.
///
/// **Pipeline flow:**
/// ```
/// Monitors (ProcessMonitor, NetworkAnalyzer, PersistenceWatcher, SystemAuditor)
///       │
///       ▼ ThreatSignal
/// ThreatCorrelator (bounded evidence window → deterministic rules)
///       │
///       ▼ ThreatAlert
/// AlertExplainer → ThreatLogger → NotificationManager → SecurityEngine (UI)
/// ```
///
/// Call `startRealTimePipeline()` once from your app's startup path.
/// Call `stopPipeline()` when monitoring should cease (e.g. on quit).
@MainActor
final class MonitorCoordinator {

    // MARK: - Configuration

    /// How often the pipeline checks for new processes between full sweeps.
    static let pipelineTickInterval: TimeInterval = 5.0

    /// How often a full monitor sweep is triggered to refresh the signal window.
    /// A full scan includes `lsof`, process table walk, and persistence baseline diff —
    /// measured at ~150–300 ms on Apple Silicon. Running every 60 s instead of every
    /// 5 s reduces steady-state CPU load by ~12× vs the naive approach.
    ///
    /// Reads `deepScanIntervalSeconds` from `UserDefaults` so the user's Settings
    /// preference is respected without restarting the pipeline.
    var deepScanInterval: TimeInterval {
        let stored = UserDefaults.standard.integer(forKey: "deepScanIntervalSeconds")
        return stored >= 300 ? TimeInterval(stored) : 300.0
    }

    // MARK: - Private

    private let engine: SecurityEngine
    private let correlator: ThreatCorrelator
    private var logger: ThreatLogger?

    private var pipelineTask: Task<Void, Never>?
    /// Retains the FSEvents-backed YARA watcher for the lifetime of the pipeline.
    private var fileSystemWatcher: FileSystemWatcher?
    /// Tracks when the last full monitor sweep ran. Initialised to `.distantPast`
    /// so the first tick always runs a deep scan.
    private var lastDeepScan: Date = .distantPast
    /// PID set from the most recent fast-check snapshot.
    /// Empty until the first fast-check tick, which seeds the baseline.
    private var lastKnownPIDs: Set<Int32> = []

    private let quickProcessQueue = DispatchQueue(
        label: "com.ehsanazish.nick.quick-process-check", qos: .utility, autoreleaseFrequency: .workItem
    )

    nonisolated private static let log = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "MonitorCoordinator"
    )

    // MARK: - Init

    /// Creates a `MonitorCoordinator` backed by the engine's shared correlator.
    ///
    /// - Parameters:
    ///   - engine: The `@MainActor`-isolated engine that owns the UI state.
    ///   - threatLogger: The persistent log to record alerts. Pass `nil` to skip logging.
    init(engine: SecurityEngine, threatLogger: ThreatLogger? = nil) {
        self.engine = engine
        self.correlator = engine.correlator
        self.logger = threatLogger
    }

    /// Testable runtime invariant: full scans and real-time monitoring feed the
    /// same correlator owned by `SecurityEngine`.
    var usesEngineCorrelator: Bool {
        correlator === engine.correlator
    }

    // MARK: - Public API

    /// Starts the continuous real-time monitoring and correlation pipeline.
    ///
    /// Launches a long-running `Task` using a **two-tier cadence**:
    ///
    /// - **Fast tick** (every `pipelineTickInterval` = 5 s): checks new processes
    ///   on a utility queue and ingests any signals.
    /// - **Deep scan** (every `deepScanInterval`): runs all monitors
    ///   (`lsof`, process walk, persistence diff, system audit) to refresh the
    ///   signal window. The first tick after `startRealTimePipeline()` always
    ///   runs a deep scan.
    ///
    /// This separation keeps steady-state CPU/battery impact low while still
    /// detecting newly injected signals within ~5 seconds of a deep scan.
    ///
    /// Safe to call multiple times — a second call replaces the existing pipeline.
    func startRealTimePipeline() {
        pipelineTask?.cancel()

        // Start FSEvents-backed YARA real-time scanner.
        do {
            let rulesDir = (Bundle.main.resourcePath ?? "") + "/Rules"
            let yaraEngine = try YARAEngine(rulesDirectory: rulesDir)
            let watcher = FileSystemWatcher(yaraEngine: yaraEngine) { [weak self] signal in
                Task { [weak self] in
                    guard let self else { return }
                    let alerts = await self.engine.ingestSignals([signal])
                    guard !alerts.isEmpty else { return }
                    for alert in alerts {
                        await NotificationManager.shared.send(for: alert)
                    }
                }
            }
            watcher.startWatching()
            fileSystemWatcher = watcher
        } catch {
            Self.log.error("FileSystemWatcher: YARAEngine init failed — \(error.localizedDescription, privacy: .public)")
        }

        pipelineTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            Self.log.info("Real-time pipeline started (tick interval: \(Self.pipelineTickInterval)s)")
            self.engine.activePipelineStatus = .running

            while !Task.isCancelled {
                await self.tick()
                try? await Task.sleep(nanoseconds: UInt64(Self.pipelineTickInterval * 1_000_000_000))
            }

            Self.log.info("Real-time pipeline stopped")
        }
    }

    /// Stops the real-time pipeline.
    func stopPipeline() {
        fileSystemWatcher?.stopWatching()
        fileSystemWatcher = nil
        pipelineTask?.cancel()
        pipelineTask = nil
        engine.activePipelineStatus = .stopped
    }

    // MARK: - Private Pipeline Tick

    private func tick() async {
        engine.recordFileEventDroppedCount(fileSystemWatcher?.droppedEventsSnapshot() ?? 0)
        // Two-tier cadence: expensive OS sweeps only every deepScanInterval.
        // Correlation runs every tick against the already-buffered signal window.
        let now = Date()
        if now.timeIntervalSince(lastDeepScan) >= deepScanInterval {
            Self.log.debug("Pipeline deep scan (last: \(self.lastDeepScan.formatted())")
            // runFullScan handles its own ingest → correlate → mergeAlerts → UI update.
            // Returning here prevents a second correlate() call racing against it.
            engine.runFullScan()
            lastDeepScan = now
            return
        }

        Self.log.debug("Pipeline fast tick (next deep scan in \(Int(self.deepScanInterval - now.timeIntervalSince(self.lastDeepScan)))s)")
        await quickTick()
    }

    // MARK: - Quick Process Tick

    private func quickTick() async {
        let newSignals = await collectQuickProcessSignals()
        // A completed tick has already advanced the PID baseline. Finish
        // ingestion so a cancellation after acceptance cannot lose evidence.
        guard !newSignals.isEmpty else { return }

        let newAlerts = await engine.ingestSignals(newSignals)
        guard !newAlerts.isEmpty else { return }

        for var alert in newAlerts {
            let explanation = await engine.explainer.explain(alert: alert, topFeatures: [])
            alert.explanation = explanation
            await logger?.log(alert: alert, explanation: explanation)
            await NotificationManager.shared.send(for: alert)
            let (fmt, outs) = buildPipeline()
            await emitAlert(alert, formatter: fmt, outputs: outs)
            Self.log.info("Quick tick alert: \(alert.title) score=\(alert.score)")
        }

        await MainActor.run { [engine, newAlerts] in
            engine.currentThreatScore = newAlerts.map { $0.score }.max() ?? engine.currentThreatScore
            engine.lastScanDate = Date()
        }
    }

    /// Process enumeration and evidence resolution can perform synchronous
    /// system calls. Keep that work serial and off MainActor. Update the PID
    /// baseline only when the current pipeline accepts the completed tick.
    func collectQuickProcessSignals(
        listPIDs: @escaping @Sendable () -> Set<Int32> = ProcessScanner.quickPIDList,
        processInfo: @escaping @Sendable (Int32) -> NickProcessInfo? = ProcessScanner.quickInfo
    ) async -> [ThreatSignal] {
        guard !Task.isCancelled else { return [] }
        let previousPIDs = lastKnownPIDs
        let trustedProcesses = engine.trustedProcessList
        let queue = quickProcessQueue
        let cancelled = OSAllocatedUnfairLock(initialState: false)
        let result: (pids: Set<Int32>, signals: [ThreatSignal])? = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                queue.async {
                    continuation.resume(returning: Self.scanQuickProcesses(
                        previousPIDs: previousPIDs,
                        trustedProcessList: trustedProcesses,
                        listPIDs: listPIDs,
                        processInfo: processInfo,
                        isCancelled: { cancelled.withLock { $0 } }
                    ))
                }
            }
        } onCancel: {
            cancelled.withLock { $0 = true }
        }
        guard !Task.isCancelled, let result else { return [] }
        lastKnownPIDs = result.pids
        return result.signals
    }

    nonisolated private static func scanQuickProcesses(
        previousPIDs: Set<Int32>,
        trustedProcessList: TrustedProcessList,
        listPIDs: () -> Set<Int32>,
        processInfo: (Int32) -> NickProcessInfo?,
        isCancelled: () -> Bool
    ) -> (pids: Set<Int32>, signals: [ThreatSignal])? {
        guard !isCancelled() else { return nil }
        let currentPIDs = listPIDs()
        // First call: seed baseline without emitting signals.
        guard !previousPIDs.isEmpty else { return (currentPIDs, []) }
        let newPIDs = currentPIDs.subtracting(previousPIDs)
        Self.log.info("quickTick: \(currentPIDs.count) current PIDs, \(newPIDs.count) new")

        var newSignals: [ThreatSignal] = []

        for pid in newPIDs {
            guard !isCancelled() else { return nil }
            guard let info = processInfo(pid) else { continue }
            guard !isCancelled() else { return nil }

            Self.log.info("quickTick: observed new PID \(pid)")

            // Check 1: Executable or interpreter argument in a writable temp directory.
            let p = info.path
            let isTempExec = !p.isEmpty && (p.hasPrefix("/tmp/") || p.hasPrefix("/private/tmp/")
                                            || p.hasPrefix("/var/tmp/")
                                            || p.hasPrefix("/private/var/folders/"))
            let interpreterBinaries: Set<String> = [
                "bash", "sh", "zsh", "python3", "python", "ruby", "perl", "node"
            ]
            let execName = p.components(separatedBy: "/").last ?? p
            let isInterpreter = interpreterBinaries.contains(execName)
            let scriptInTmp = info.arguments.first {
                $0.hasPrefix("/tmp/") || $0.hasPrefix("/private/tmp/") || $0.hasPrefix("/var/tmp/")
            }

            if (isTempExec || (isInterpreter && scriptInTmp != nil)), info.signingStatus == .invalid {
                let detectedPath = scriptInTmp ?? p
                newSignals.append(ThreatSignal(
                    source: .process,
                    severity: .high,
                    title: "Invalidly signed script executing from temp directory",
                    description: "'\(info.name)' (PID \(pid)) has an invalid signature and is executing '\(detectedPath)' from a writable temporary location.",
                    context: ThreatSignalContext(
                        processInfo: info,
                        metadata: ["reason": "invalid_temp_signature", "script_path": detectedPath]
                    )
                ))
            } else if (isTempExec || (isInterpreter && scriptInTmp != nil)), info.signingStatus == .unsigned {
                let detectedPath = scriptInTmp ?? p
                newSignals.append(ThreatSignal(
                    source: .process,
                    severity: .medium,
                    title: "Unsigned script executing from temp directory",
                    description: "'\(info.name)' (PID \(pid)) is executing '\(detectedPath)' from a writable temporary location. This is common during development and installation; Nick will look for additional suspicious behavior.",
                    context: ThreatSignalContext(
                        processInfo: info,
                        metadata: ["reason": "unsigned_temp_path", "script_path": detectedPath]
                    )
                ))
            }

            // Check 2: LOLBin argument patterns
            let parentInfo = processInfo(info.parentPID)
            if let signal = LOLBinDetector.evaluate(
                info, parentName: parentInfo?.name,
                trustedProcessList: trustedProcessList
            ) {
                newSignals.append(signal)
            }

            // Check 3: Suspicious parent → child chain
            if let parent = parentInfo {
                let chain = ParentChainAnalyzer.ProcessChain(processes: [parent, info])
                if let signal = ParentChainAnalyzer.evaluateChain(
                    chain, trustedProcessList: trustedProcessList
                ) {
                    newSignals.append(signal)
                }
            }
        }

        if !newSignals.isEmpty {
            Self.log.info("Quick tick: \(newSignals.count) signal(s) from \(newPIDs.count) new PID(s)")
        }
        return (currentPIDs, newSignals)
    }
}

// MARK: - PipelineStatus

/// The operational state of `MonitorCoordinator`'s real-time pipeline.
enum PipelineStatus: String, Sendable {
    case stopped  = "Stopped"
    case running  = "Running"
    case degraded = "Degraded"

    var systemImage: String {
        switch self {
        case .stopped:  "pause.circle"
        case .running:  "play.circle"
        case .degraded: "exclamationmark.circle"
        }
    }
}
