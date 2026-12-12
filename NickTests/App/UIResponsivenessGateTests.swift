import AppKit
import Darwin
import XCTest
@testable import Nick

private final class ProbeReportBox: @unchecked Sendable {
    private let lock = NSLock()
    private var value: UIResponsivenessProbe.Report?
    func store(_ value: UIResponsivenessProbe.Report) { lock.withLock { self.value = value } }
    func load() -> UIResponsivenessProbe.Report? { lock.withLock { value } }
}

@MainActor
private final class ProbeButtonTarget: NSObject {
    var clicks = 0
    @objc func click() { clicks += 1 }
}

final class UIResponsivenessGateTests: XCTestCase {
    private func helper(_ mode: String, route: String) throws -> UIResponsivenessProbe.Report {
        let executable = Bundle.main.bundleURL.deletingLastPathComponent()
            .appendingPathComponent("NickUIWatchdogProbe")
        XCTAssertTrue(FileManager.default.isExecutableFile(atPath: executable.path),
                      "Build the test target; a missing watchdog cannot be skipped")
        let process = Process()
        process.executableURL = executable
        process.arguments = [mode, route]
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin"]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try process.run()
        let timeout = DispatchWorkItem {
            if process.isRunning { process.terminate() }
        }
        DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + 5, execute: timeout)
        defer { timeout.cancel() }
        process.waitUntilExit()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        let report = try JSONDecoder().decode(UIResponsivenessProbe.Report.self, from: data)
        XCTAssertEqual(process.terminationStatus, report.passed ? 0 : 86)
        XCTAssertEqual(report.route, route)
        XCTAssertLessThanOrEqual(report.maximumOutstandingPings, 1)
        attach(report, named: "controlled/\(mode)/\(route)")
        return report
    }

    private func attach(_ report: UIResponsivenessProbe.Report, named name: String) {
        guard let data = try? JSONEncoder().encode(report) else {
            return XCTFail("Could not encode bounded UI metrics")
        }
        XCTContext.runActivity(named: name) { activity in
            let attachment = XCTAttachment(data: data, uniformTypeIdentifier: "public.json")
            attachment.name = "ui-responsiveness.json"
            attachment.lifetime = .keepAlways
            activity.add(attachment)
        }
    }

    func testDisposableHealthyHostPassesStableContentAndInputGate() throws {
        let report = try helper("healthy", route: "menu-bar")
        XCTAssertTrue(report.passed)
        XCTAssertNil(report.failure)
        XCTAssertGreaterThanOrEqual(report.acknowledgedPings, 3)
    }

    func testControlledMainQueueStallFailsWithoutWaitingForMainQueueRecovery() throws {
        let report = try helper("stall", route: "diagnostics")
        XCTAssertFalse(report.passed)
        XCTAssertEqual(report.failure, "main-thread-stall")
        XCTAssertLessThan(report.elapsedSeconds, 2,
                          "The failure must be emitted while the ten-second controlled stall is still active")
    }

    func testResponsiveButBlankHostFailsTheOpeningDeadline() throws {
        let report = try helper("no-content", route: "notification")
        XCTAssertEqual(report.failure, "opening-deadline")
        XCTAssertGreaterThan(report.acknowledgedPings, 3)
    }

    func testFlickerFailsEvenWhenTheWindowWasInitiallyUsable() throws {
        let report = try helper("flicker", route: "dock")
        XCTAssertEqual(report.failure, "window-became-unusable")
        XCTAssertNotNil(report.firstUsableSeconds)
    }

    @MainActor
    func testRealOpeningEntryPointsStayUsableAcrossClosedAndVisibleCases() async throws {
        let existing = NSApp.nickMainWindow
        let window = existing ?? NSWindow(contentRect: NSRect(x: 0, y: 0, width: 320, height: 200),
            styleMask: [.titled, .closable], backing: .buffered, defer: false)
        let previousIdentifier = window.identifier
        let previousContent = window.contentView
        let previousDelegate = window.delegate
        let previousFrame = window.frame
        let previousVisible = window.isVisible
        let previousPolicy = NSApp.activationPolicy()
        window.identifier = .init("main")
        window.setContentSize(NSSize(width: 320, height: 200))
        let target = ProbeButtonTarget()
        let button = NSButton(title: "Synthetic input", target: target, action: #selector(ProbeButtonTarget.click))
        button.frame = NSRect(x: 10, y: 10, width: 200, height: 40)
        let content = NSView(frame: NSRect(x: 0, y: 0, width: 320, height: 200))
        content.addSubview(button)
        window.contentView = content
        let delegate = AppDelegate()
        let center = NotificationCenter()
        delegate.openMainWindowAction = { XCTFail("Existing test window must not recreate its scene") }
        defer {
            delegate.openMainWindowAction = nil
            window.contentView = previousContent
            window.delegate = previousDelegate
            window.identifier = previousIdentifier
            window.setFrame(previousFrame, display: false)
            if previousVisible { window.orderFront(nil) } else { window.orderOut(nil) }
            if existing == nil { window.close() }
            NSApp.setActivationPolicy(previousPolicy)
        }
        for route in ["menu-bar", "dock", "notification"] {
            for repetition in 0..<3 {
                for alreadyVisible in [false, true] {
                    if alreadyVisible { window.orderFront(nil) } else { window.orderOut(nil) }
                    let completed = expectation(description: "\(route) stable \(repetition)/\(alreadyVisible)")
                    let box = ProbeReportBox()
                    let beforeClicks = target.clicks
                    let probe = UIResponsivenessProbe(route: route,
                        limits: .init(openSeconds: 2, stallSeconds: 0.75, stableSeconds: 0.3, totalSeconds: 5),
                        ping: { reply in
                            DispatchQueue.main.async {
                                button.performClick(nil)
                                reply(.init(visible: window.isVisible && !window.isMiniaturized,
                                            expectedContent: button.superview === content,
                                            acceptsInput: target.clicks > beforeClicks))
                            }
                        }, completion: { report in
                            box.store(report)
                            if !report.passed {
                                // This is the inert XCTest host, never the installed app/extension.
                                // An off-main failure must fail CI even if XCTest's main actor is frozen.
                                if let data = try? JSONEncoder().encode(report) {
                                    FileHandle.standardError.write(data)
                                }
                                exit(87)
                            }
                            completed.fulfill()
                        })
                    probe.start()
                    switch route {
                    case "dock": XCTAssertTrue(delegate.applicationShouldHandleReopen(NSApp, hasVisibleWindows: alreadyVisible))
                    case "notification":
                        let id = UUID()
                        delegate.openAlert(id, notificationCenter: center)
                        XCTAssertEqual(delegate.notificationNavigation.take(), id)
                    default: delegate.openMainWindow()
                    }
                    await fulfillment(of: [completed], timeout: 6)
                    let report = try XCTUnwrap(box.load())
                    XCTAssertTrue(report.passed)
                    attach(report, named: "entry-point/\(route)/\(repetition)/visible=\(alreadyVisible)")
                    XCTAssertLessThanOrEqual(report.maximumOutstandingPings, 1)
                }
            }
        }
    }
}
