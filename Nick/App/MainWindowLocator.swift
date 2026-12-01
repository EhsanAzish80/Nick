// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import AppKit
import OSLog

// MARK: - Main window lookup

extension NSApplication {

    /// The SwiftUI `Window("Nick", id: "main")` window.
    ///
    /// Don't match on the title: `navigationTitle` renames the window to the
    /// current page ("Home", "Overview", …). Don't take the first non-panel
    /// window either: the menu bar icon's `NSStatusBarWindow` and the Settings
    /// window are in `windows` too, and picking one of those is why a menu bar
    /// click used to show the Dock icon without bringing the window forward.
    var nickMainWindow: NSWindow? {
        let candidates = windows.filter(MainWindowLocator.isCandidate)
        return candidates.first { MainWindowLocator.isMainIdentifier($0.identifier?.rawValue) }
            ?? candidates.first
    }
}

enum MainWindowLocator {

    /// SwiftUI names the window after the scene id ("main", "main-AppWindow-1").
    static func isMainIdentifier(_ identifier: String?) -> Bool {
        guard let identifier else { return false }
        return identifier == "main" || identifier.hasPrefix("main-")
    }

    static func isSettingsIdentifier(_ identifier: String?) -> Bool {
        identifier?.localizedCaseInsensitiveContains("settings") ?? false
    }

    @MainActor
    static func isCandidate(_ window: NSWindow) -> Bool {
        !window.isSheet
            && !(window is NSPanel)
            && !String(describing: type(of: window)).contains("StatusBar")
            && !isSettingsIdentifier(window.identifier?.rawValue)
    }
}

/// Private-package observability, not activation policy. Captures only this
/// process's scalar AppKit state. No title, URL, key content or other-app name.
@MainActor
final class WindowActivationDiagnostics {
    enum Event: String, Codable, Sendable {
        case launch, statusClick, openRequested, activationRequested, existingWindowShown, sceneRequested
        case focusRepairBefore, focusRepairAfter, focusRepairSkipped, explicitCloseBefore, explicitCloseAfter
        case notificationOpen, dockOpen, delegateAttached, viewAppeared, viewTaskBeforeActivation, viewTaskAfterActivation
        case appActive, appInactive, appHidden, appUnhidden
        case windowKey, windowNotKey, windowOcclusion, windowWillClose, windowMiniaturized, windowDeminiaturized
        case capacityReached
    }
    struct State: Codable, Equatable, Sendable {
        var active = false, hidden = false
        var policy = 0, candidateCount = 0, windowNumber = 0, windowRole = 0, delegateRole = 0
        var visible = false, miniaturized = false, key = false, main = false
        var onActiveSpace = false, occlusionVisible = false, hidesOnDeactivate = false
    }
    struct Entry: Codable, Sendable {
        let sequence: Int
        let event: Event
        let uptime: TimeInterval
        let timestamp: TimeInterval
        let state: State
    }
    static let shared = WindowActivationDiagnostics(enabled: PrivateDiagnosticBuild.enabled)
    private static let logger = Logger(subsystem: "com.ehsanazish.nick", category: "WindowActivation")
    private let enabled: Bool
    private let capacity: Int
    private let captureSeconds: TimeInterval
    private let clock: () -> TimeInterval
    private let state: (NSWindow?) -> State
    private let sink: (Entry) -> Void
    private let center: NotificationCenter
    private var observers: [NSObjectProtocol] = []
    private var armedUntil = -TimeInterval.infinity
    private(set) var recordedCount = 0

    init(enabled: Bool, capacity: Int = 256, captureSeconds: TimeInterval = 5,
         center: NotificationCenter = .default,
         clock: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime },
         state: ((NSWindow?) -> State)? = nil, sink: ((Entry) -> Void)? = nil) {
        self.enabled = enabled
        self.capacity = max(2, min(capacity, 256))
        self.captureSeconds = max(0.1, min(captureSeconds, 10))
        self.center = center
        self.clock = clock
        self.state = state ?? Self.snapshot
        self.sink = sink ?? { entry in
            guard let bytes = try? JSONEncoder().encode(entry), let payload = String(data: bytes, encoding: .utf8) else { return }
            Self.logger.notice("activation-v1 \(payload, privacy: .public)")
        }
    }

    /// Five seconds per open/close request; lifetime cap includes a final marker.
    /// There is no polling, timer, file writer or extension-health payload.
    func begin(_ event: Event, window: NSWindow? = nil) {
        guard enabled, recordedCount < capacity else { return }
        armedUntil = clock() + captureSeconds
        record(event, window: window)
    }

    func record(_ event: Event, window: NSWindow? = nil) {
        guard enabled, recordedCount < capacity else { return }
        let now = clock()
        guard now <= armedUntil else { return }
        recordedCount += 1
        sink(Entry(sequence: recordedCount, event: recordedCount == capacity ? .capacityReached : event,
                   uptime: now, timestamp: Date().timeIntervalSince1970, state: state(window)))
    }

    func startObserving() {
        guard enabled, observers.isEmpty else { return }
        let events: [(Notification.Name, Event, Bool)] = [
            (NSApplication.didBecomeActiveNotification, .appActive, false),
            (NSApplication.didResignActiveNotification, .appInactive, false),
            (NSApplication.didHideNotification, .appHidden, false),
            (NSApplication.didUnhideNotification, .appUnhidden, false),
            (NSWindow.didBecomeKeyNotification, .windowKey, true),
            (NSWindow.didResignKeyNotification, .windowNotKey, true),
            (NSWindow.didChangeOcclusionStateNotification, .windowOcclusion, true),
            (NSWindow.willCloseNotification, .windowWillClose, true),
            (NSWindow.didMiniaturizeNotification, .windowMiniaturized, true),
            (NSWindow.didDeminiaturizeNotification, .windowDeminiaturized, true)
        ]
        for (name, event, windowOnly) in events {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { [weak self] note in
                let window = note.object as? NSWindow
                MainActor.assumeIsolated {
                    if windowOnly {
                        guard let window, MainWindowLocator.isMainIdentifier(window.identifier?.rawValue) else { return }
                    }
                    self?.record(event, window: window)
                }
            })
        }
    }

    func stopObserving() {
        for observer in observers { center.removeObserver(observer) }
        observers.removeAll()
    }

    static func snapshot(_ suppliedWindow: NSWindow?) -> State {
        let window = suppliedWindow ?? NSApp.nickMainWindow
        return State(active: NSApp.isActive, hidden: NSApp.isHidden,
            policy: NSApp.activationPolicy().rawValue,
            candidateCount: NSApp.windows.filter(MainWindowLocator.isCandidate).count,
            windowNumber: window?.windowNumber ?? 0,
            windowRole: window.map { MainWindowLocator.isMainIdentifier($0.identifier?.rawValue) ? 1 : 2 } ?? 0,
            delegateRole: window?.delegate == nil ? 0 : (window?.delegate is MainWindowDelegate ? 1 : 2),
            visible: window?.isVisible ?? false, miniaturized: window?.isMiniaturized ?? false,
            key: window?.isKeyWindow ?? false, main: window?.isMainWindow ?? false,
            onActiveSpace: window?.isOnActiveSpace ?? false,
            occlusionVisible: window?.occlusionState.contains(.visible) ?? false,
            hidesOnDeactivate: window?.hidesOnDeactivate ?? false)
    }
}
