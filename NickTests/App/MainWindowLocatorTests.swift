// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import AppKit
import XCTest
@testable import Nick

final class MainWindowLocatorTests: XCTestCase {
    @MainActor
    func testDisabledActivationRecorderDoesNotSampleOrEmit() {
        let recorder = WindowActivationDiagnostics(enabled: false,
            state: { _ in XCTFail("Disabled recorder must not sample AppKit"); return .init() },
            sink: { _ in XCTFail("Disabled recorder must not emit") })
        recorder.startObserving()
        recorder.begin(.openRequested)
        recorder.record(.windowOcclusion)
        recorder.stopObserving()
        XCTAssertEqual(recorder.recordedCount, 0)
    }

    @MainActor
    func testActivationCaptureExpiresRearmsAndEndsWithCapacityMarker() {
        var now: TimeInterval = 10
        var entries: [WindowActivationDiagnostics.Entry] = []
        let recorder = WindowActivationDiagnostics(enabled: true, capacity: 3,
            clock: { now }, state: { _ in .init() }, sink: { entries.append($0) })
        recorder.record(.windowOcclusion)
        XCTAssertTrue(entries.isEmpty)
        recorder.begin(.openRequested)
        now = 15.1
        recorder.record(.appHidden)
        XCTAssertEqual(entries.count, 1, "Expired capture must not log background transitions")
        recorder.begin(.explicitCloseBefore)
        recorder.record(.explicitCloseAfter)
        for _ in 0..<100 { recorder.begin(.openRequested) }
        XCTAssertEqual(entries.map(\.sequence), [1, 2, 3])
        XCTAssertEqual(entries.map(\.event), [.openRequested, .explicitCloseBefore, .capacityReached])
        XCTAssertEqual(entries.map(\.uptime), [10, 15.1, 15.1])
    }

    @MainActor
    func testActivationRecorderHasAnAbsoluteLifetimeBound() {
        var emitted = 0
        var last: WindowActivationDiagnostics.Event?
        let recorder = WindowActivationDiagnostics(enabled: true, capacity: 100_000,
            state: { _ in .init() }, sink: { emitted += 1; last = $0.event })
        for _ in 0..<2_000 { recorder.begin(.openRequested) }
        XCTAssertEqual(emitted, 256)
        XCTAssertEqual(last, .capacityReached)
    }

    @MainActor
    func testActivationObserverFiltersUnrelatedWindowsAndStops() {
        let center = NotificationCenter()
        let main = NSWindow(contentRect: .zero, styleMask: [], backing: .buffered, defer: true)
        main.identifier = .init("main")
        let settings = NSWindow(contentRect: .zero, styleMask: [], backing: .buffered, defer: true)
        settings.identifier = .init("settings")
        var events: [WindowActivationDiagnostics.Event] = []
        let recorder = WindowActivationDiagnostics(enabled: true, center: center,
            state: { _ in .init() }, sink: { events.append($0.event) })
        recorder.startObserving()
        recorder.startObserving()
        defer { recorder.stopObserving() }
        recorder.begin(.openRequested)
        center.post(name: NSWindow.didChangeOcclusionStateNotification, object: settings)
        center.post(name: NSWindow.didChangeOcclusionStateNotification, object: main)
        XCTAssertEqual(events, [.openRequested, .windowOcclusion])
        recorder.stopObserving()
        center.post(name: NSWindow.willCloseNotification, object: main)
        XCTAssertEqual(events.count, 2)
    }

    @MainActor
    func testActivationSnapshotOmitsWindowTitleAndOtherStrings() throws {
        let window = NSWindow(contentRect: .zero, styleMask: [], backing: .buffered, defer: true)
        window.identifier = .init("main")
        window.title = "PRIVATE-filename-token-marker"
        window.hidesOnDeactivate = true
        var entry: WindowActivationDiagnostics.Entry?
        let recorder = WindowActivationDiagnostics(enabled: true, sink: { entry = $0 })
        recorder.begin(.openRequested, window: window)
        let captured = try XCTUnwrap(entry)
        XCTAssertTrue(captured.state.hidesOnDeactivate)
        XCTAssertEqual(captured.state.windowRole, 1)
        let bytes = try JSONEncoder().encode(captured)
        XCTAssertLessThan(bytes.count, 1_024, "Scalar event payload must remain small")
        let text = String(decoding: bytes, as: UTF8.self)
        XCTAssertFalse(text.contains(window.title))
        XCTAssertFalse(text.contains("/Users/"))
    }

    @MainActor
    func testEnabledDiagnosticsRecordRealDockOpenAndCloseWithoutUndoingClose() async {
        await withMainWindow { window, delegate in
            var entries: [WindowActivationDiagnostics.Entry] = []
            let recorder = WindowActivationDiagnostics(enabled: true, sink: { entries.append($0) })
            delegate.activationDiagnostics = recorder
            window.orderOut(nil)
            XCTAssertTrue(delegate.applicationShouldHandleReopen(NSApp, hasVisibleWindows: false))
            XCTAssertTrue(window.isVisible)
            XCTAssertFalse(MainWindowDelegate(diagnostics: recorder).windowShouldClose(window))
            try? await Task.sleep(for: .milliseconds(200))
            XCTAssertFalse(window.isVisible)
            XCTAssertEqual(entries.first?.event, .dockOpen)
            XCTAssertEqual(entries.first(where: { $0.event == .existingWindowShown })?.state.visible, true)
            XCTAssertEqual(entries.first(where: { $0.event == .explicitCloseAfter })?.state.visible, false)
            XCTAssertEqual(entries.first(where: { $0.event == .explicitCloseAfter })?.state.policy,
                           NSApplication.ActivationPolicy.accessory.rawValue)
            XCTAssertEqual(entries.last?.event, .focusRepairSkipped)
        }
    }

    func test_matchesTheMainSceneIdentifier() {
        XCTAssertTrue(MainWindowLocator.isMainIdentifier("main"))
        XCTAssertTrue(MainWindowLocator.isMainIdentifier("main-AppWindow-1"))
        XCTAssertFalse(MainWindowLocator.isMainIdentifier("mainly"))
        XCTAssertFalse(MainWindowLocator.isMainIdentifier(nil))
    }

    func test_recognisesTheSettingsWindow() {
        XCTAssertTrue(MainWindowLocator.isSettingsIdentifier("com_apple_SwiftUI_Settings_window"))
        XCTAssertFalse(MainWindowLocator.isSettingsIdentifier("main-AppWindow-1"))
    }

    @MainActor
    func test_hiddenWindowReopensThroughMenuBarEntryPoint() async {
        await withMainWindow { window, delegate in
            delegate.openMainWindow()
            let closeDelegate = window.delegate
            XCTAssertFalse(closeDelegate?.windowShouldClose?(window) ?? true)
            XCTAssertEqual(NSApp.activationPolicy(), .accessory)
            XCTAssertFalse(window.isVisible)

            let presented = expectation(description: "One presentation after leaving accessory mode")
            let recorder = WindowActivationDiagnostics(enabled: true, sink: { entry in
                if entry.event == .existingWindowShown { presented.fulfill() }
            })
            delegate.activationDiagnostics = recorder
            let windowNumber = window.windowNumber
            var sceneRequests = 0
            delegate.openMainWindowAction = { sceneRequests += 1 }

            delegate.openFromStatusItem()
            delegate.openFromStatusItem()
            XCTAssertFalse(window.isVisible, "Do not order the window from inside the role change")
            await fulfillment(of: [presented], timeout: 1)
            try? await Task.sleep(for: .milliseconds(250))
            XCTAssertEqual(window.windowNumber, windowNumber)
            XCTAssertTrue(window.isVisible)
            XCTAssertEqual(sceneRequests, 0, "An existing window must not be recreated")
        }
    }

    @MainActor
    func test_dockReopenShowsHiddenWindow() async {
        await withMainWindow { window, delegate in
            window.orderOut(nil)
            XCTAssertTrue(delegate.applicationShouldHandleReopen(NSApp, hasVisibleWindows: false))
            XCTAssertTrue(window.isVisible)
        }
    }

    @MainActor
    func test_notificationReopensMinimizedWindowAndPreservesAlertID() async {
        await withMainWindow { window, delegate in
            window.makeKeyAndOrderFront(nil)
            window.miniaturize(nil)
            try? await Task.sleep(for: .milliseconds(150))
            XCTAssertTrue(window.isMiniaturized)
            let center = NotificationCenter()
            let alertID = UUID()
            let navigated = expectation(description: "Alert navigation after window activation")
            let token = center.addObserver(forName: .nickNavigateToAlert, object: nil, queue: nil) { note in
                let receivedAlertID = note.userInfo?["alertID"] as? UUID
                MainActor.assumeIsolated {
                    XCTAssertFalse(window.isMiniaturized)
                    XCTAssertTrue(window.isVisible)
                    XCTAssertEqual(receivedAlertID, alertID)
                    navigated.fulfill()
                }
            }
            defer { center.removeObserver(token) }
            var sceneRequests = 0
            delegate.openMainWindowAction = { sceneRequests += 1 }
            delegate.openAlert(alertID, notificationCenter: center)
            XCTAssertEqual(sceneRequests, 0, "An existing window must not be recreated")
            await fulfillment(of: [navigated], timeout: 1)
        }
    }

    @MainActor
    func testCloseAfterMenuClickIsNotUndoneByDeferredFocusRepair() async {
        await withMainWindow { window, delegate in
            delegate.openMainWindow()
            XCTAssertTrue(window.isVisible)
            XCTAssertFalse(window.delegate?.windowShouldClose?(window) ?? true)
            XCTAssertFalse(window.isVisible)
            try? await Task.sleep(for: .milliseconds(200))
            XCTAssertFalse(window.isVisible, "A focus callback must not reopen a window the user closed")
            XCTAssertEqual(NSApp.activationPolicy(), .accessory)
        }
    }

    @MainActor
    func testPendingStatusItemOpenDoesNotUndoExplicitClose() async {
        await withMainWindow { window, delegate in
            delegate.openMainWindow()
            let closeDelegate = window.delegate
            XCTAssertFalse(closeDelegate?.windowShouldClose?(window) ?? true)

            delegate.openFromStatusItem()
            XCTAssertFalse(closeDelegate?.windowShouldClose?(window) ?? true)
            try? await Task.sleep(for: .milliseconds(250))
            XCTAssertFalse(window.isVisible)
            XCTAssertEqual(NSApp.activationPolicy(), .accessory)
        }
    }

    @MainActor
    func testRepeatedMenuClicksFocusOneExistingWindowWithoutSceneRecreation() async {
        await withMainWindow { window, delegate in
            var recreated = 0
            delegate.openMainWindowAction = { recreated += 1 }
            let windowNumber = window.windowNumber
            for _ in 0..<3 { delegate.openMainWindow() }
            try? await Task.sleep(for: .milliseconds(200))
            XCTAssertEqual(recreated, 0)
            XCTAssertEqual(window.windowNumber, windowNumber)
            XCTAssertTrue(window.isVisible)
            XCTAssertEqual(NSApp.activationPolicy(), .regular)
        }
    }

    @MainActor
    private func withMainWindow(_ check: @MainActor (NSWindow, AppDelegate) async -> Void) async {
        // The inert XCTest app host owns this window, not the installed Nick app.
        let existing = NSApp.nickMainWindow
        let window = existing ?? NSWindow(
            contentRect: NSRect(x: 0, y: 0, width: 320, height: 200),
            styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false
        )
        if existing == nil { window.identifier = NSUserInterfaceItemIdentifier("main") }
        let visible = window.isVisible
        let minimized = window.isMiniaturized
        let previousDelegate = window.delegate
        let policy = NSApp.activationPolicy()
        let delegate = AppDelegate()
        await check(window, delegate)
        // Allow the existing 100 ms window-ordering callback to finish before cleanup.
        try? await Task.sleep(for: .milliseconds(150))
        delegate.openMainWindowAction = nil
        window.delegate = previousDelegate
        if minimized { window.miniaturize(nil) }
        else if visible { window.makeKeyAndOrderFront(nil) }
        else { window.orderOut(nil) }
        if existing == nil { window.close() }
        NSApp.setActivationPolicy(policy)
    }

}
