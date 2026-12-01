// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// Standalone helper target. The distributed app does not install this service.
let daemon = HelperDaemon()
let listener = NSXPCListener(machServiceName: NickHelperMachServiceName)
listener.setConnectionCodeSigningRequirement(HelperDaemon.clientRequirement)
listener.delegate = daemon
listener.resume()

RunLoop.main.run()
