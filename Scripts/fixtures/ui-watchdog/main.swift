import Foundation
import Darwin

// Disposable test process only. It never opens Nick, an extension or a real credential.
let arguments = CommandLine.arguments
let allowedModes = ["healthy", "stall", "no-content", "flicker"]
guard arguments.count == 3, allowedModes.contains(arguments[1]),
      ["menu-bar", "dock", "notification", "diagnostics", "incident-ingestion"].contains(arguments[2]) else {
    exit(64)
}
let mode = arguments[1]
let route = arguments[2]
let origin = ProcessInfo.processInfo.systemUptime
let probe = UIResponsivenessProbe(route: route,
    limits: .init(openSeconds: 1, stallSeconds: 0.25, stableSeconds: 0.4, totalSeconds: 2),
    ping: { reply in
        DispatchQueue.main.async {
            let elapsed = ProcessInfo.processInfo.systemUptime - origin
            reply(.init(visible: mode != "flicker" || elapsed < 0.15,
                        expectedContent: mode != "no-content", acceptsInput: true))
        }
    }, completion: { report in
        guard let data = try? JSONEncoder().encode(report) else { exit(65) }
        FileHandle.standardOutput.write(data)
        FileHandle.standardOutput.write(Data([10]))
        exit(report.passed ? 0 : 86)
    })
if mode == "stall" {
    DispatchQueue.main.async { Thread.sleep(forTimeInterval: 10) }
}
probe.start()
RunLoop.main.run()
