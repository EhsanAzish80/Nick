// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation
import os

// MARK: - ConnectionScannerError

/// Errors thrown by `ConnectionScanner`.
enum ConnectionScannerError: LocalizedError {
    /// `ProcNetHelper` returned no connections and `lsof` is also unavailable.
    case unavailable

    var errorDescription: String? {
        "Network connection scan failed: proc_pidfdinfo returned no data and lsof is unavailable."
    }
}

// MARK: - ConnectionScanner

/// Enumerates active network connections using `proc_pidfdinfo` (no subprocess spawn).
///
/// Phase 1 used `lsof` which required spawning a subprocess (~100ms overhead per scan).
/// Phase 4 replaces that with direct `proc_pidfdinfo` calls via `ProcNetHelper`,
/// reducing scan overhead and removing the `/usr/sbin/lsof` file-system dependency.
///
/// `lsof` is kept as a fallback if `proc_pidfdinfo` returns zero connections
/// (e.g. running inside a restrictive sandbox where proc_info access is limited).
struct ConnectionScanner {

    // MARK: - Private

    private static let logger = Logger(
        subsystem: "com.ehsanazish.nick",
        category: "ConnectionScanner"
    )

    /// Names of common shell/scripting interpreters — used to preserve network context for the dedicated reverse-shell detector.
    private static let shellNames: Set<String> = [
        "bash", "sh", "zsh", "csh", "tcsh", "ksh", "fish", "python", "python3",
        "ruby", "perl", "node", "nc", "netcat", "ncat"
    ]

    // MARK: - Public API

    /// Scans all active network connections visible to the current user.
    ///
    /// Uses `ProcNetHelper.listConnections()` (proc_pidfdinfo) as the primary path.
    /// Falls back to `lsof` if proc_pidfdinfo returns zero results (e.g. under a
    /// sandbox that blocks proc_info calls).
    ///
    /// - Returns: Array of `NetworkConnectionInfo`.
    /// - Throws: `ConnectionScannerError.unavailable` if both paths fail.
    func scan() async throws -> [NetworkConnectionInfo] {
        // Primary path: proc_pidfdinfo (no subprocess, ~100ms faster)
        let procResults = ProcNetHelper.listConnections()

        // Validate: if proc_pidfdinfo returned entries but every local address is
        // zeroed (0.0.0.0 / ::), the kernel denied access and the data is garbage.
        // Fall through to lsof so the user sees real connections instead of blanks.
        let validProc = procResults.filter {
            $0.localAddress != "0.0.0.0" && $0.localAddress != "::"
        }
        if !procResults.isEmpty && !validProc.isEmpty {
            Self.logger.debug("Network scan (proc_pidfdinfo): \(procResults.count) connections")
            return procResults
        }
        if !procResults.isEmpty {
            Self.logger.warning("Network scan (proc_pidfdinfo): all addresses zeroed — falling back to lsof")
        }

        // Fallback: lsof subprocess (available outside sandbox environments)
        let lsofPath = "/usr/sbin/lsof"
        guard FileManager.default.isExecutableFile(atPath: lsofPath) else {
            throw ConnectionScannerError.unavailable
        }

        let output = try await ScanCommand.run(lsofPath, arguments: LsofConnectionParser.arguments)
        let lsofConnections = LsofConnectionParser.parse(output)
        Self.logger.info("Network scan (lsof fallback): \(lsofConnections.count) connections")
        return lsofConnections
    }

    // MARK: - Signal Generation

    /// Placeholder addresses produced when `ProcNetHelper` fails to resolve a
    /// peer address — these are not real connections and must never raise alerts.
    private static let bogusRemoteAddresses: Set<String> = [
        "0.0.0.0", "::", "", "0:0:0:0:0:0:0:0"
    ]

    /// Derives threat signals from a list of active connections.
    ///
    /// Detection rules:
    /// - Shell process with outbound `ESTABLISHED` connection → `.medium` observation
    ///   (the context-aware `ReverseShellDetector` decides whether it is a threat)
    /// - Unexpected listener on well-known ports → `.info`
    /// - Numeric outbound endpoint → `.info` observation; DNS use is unknown
    ///
    /// - Parameter connections: Output of `scan()`.
    /// - Returns: Zero or more signals.
    func signals(from connections: [NetworkConnectionInfo]) -> [ThreatSignal] {
        var signals: [ThreatSignal] = []

        for conn in connections {
            let name = conn.processName.lowercased()

            // A shell owning a socket is not enough to call it a reverse shell.
            // SSH, developer tools, package managers, and remote terminals all do
            // this legitimately. Preserve the observation for correlation; the
            // context-aware ReverseShellDetector separately checks signing, parent,
            // protocol, direction, and port before emitting high-confidence evidence.
            if Self.shellNames.contains(name),
               conn.state == .established,
               conn.isOutbound {
                signals.append(ThreatSignal(
                    source: .network,
                    severity: .medium,
                    title: "Shell process has a network connection",
                    description: "'\(conn.processName)' (PID \(conn.pid)) has an outbound connection to \(conn.remoteAddress ?? "unknown"):\(conn.remotePort.map(String.init) ?? "?"). This is common for SSH and developer tools and is not proof of a reverse shell.",
                    context: ThreatSignalContext(networkInfo: conn, metadata: ["reason": "shell_network_observation", "process": conn.processName])
                ))
                continue
            }

            // Socket endpoints are numeric even after DNS lookup. Preserve visibility
            // without inferring DNS bypass or granting trust from an app name.
            if conn.isOutbound,
               conn.state == .established,
               let remote = conn.remoteAddress,
               !Self.bogusRemoteAddresses.contains(remote),               // skip ProcNetHelper failures
               !remote.hasPrefix("fe80:"),                                // skip IPv6 link-local
               !remote.hasPrefix("fd"),                                    // skip ULA IPv6 (fd00::/8)
               !remote.hasPrefix("fc"),                                    // skip ULA IPv6 (fc00::/8)
               !remote.hasPrefix("::1"),                                   // skip IPv6 loopback
               isRawIP(remote),
               !isLoopback(remote),
               !isPrivateAddress(remote) {                                 // skip LAN / RFC-1918 traffic
                signals.append(ThreatSignal(
                    source: .network,
                    severity: .info,
                    title: "Outbound connection observed",
                    description: "'\(conn.processName)' (PID \(conn.pid)) is connected to \(remote):\(conn.remotePort.map(String.init) ?? "?").",
                    context: ThreatSignalContext(networkInfo: conn, metadata: [
                        "reason": "raw_ip_outbound", // Stable identifier for retained evidence.
                        "dnsResolution": "unknown",
                        "process": conn.processName
                    ])
                ))
            }
        }

        return signals
    }

    // MARK: - Helpers

    private func isRawIP(_ address: String) -> Bool {
        // IPv4: four octets; IPv6: colons
        let ipv4 = address.split(separator: ".").count == 4
            && address.split(separator: ".").allSatisfy { Int($0) != nil }
        let ipv6 = address.contains(":") && !address.contains(" ")
        return ipv4 || ipv6
    }

    private func isLoopback(_ address: String) -> Bool {
        address == "127.0.0.1" || address == "::1" || address.hasPrefix("127.")
    }

    /// Returns `true` for RFC-1918 private-network addresses (LAN traffic that
    /// should never produce a raw-IP alert).
    private func isPrivateAddress(_ address: String) -> Bool {
        address.hasPrefix("10.")       ||
        address.hasPrefix("192.168.") ||
        address.hasPrefix("172.16.")  ||
        address.hasPrefix("172.17.")  ||
        address.hasPrefix("172.18.")  ||
        address.hasPrefix("172.19.")  ||
        address.hasPrefix("172.20.")  ||
        address.hasPrefix("172.21.")  ||
        address.hasPrefix("172.22.")  ||
        address.hasPrefix("172.23.")  ||
        address.hasPrefix("172.24.")  ||
        address.hasPrefix("172.25.")  ||
        address.hasPrefix("172.26.")  ||
        address.hasPrefix("172.27.")  ||
        address.hasPrefix("172.28.")  ||
        address.hasPrefix("172.29.")  ||
        address.hasPrefix("172.30.")  ||
        address.hasPrefix("172.31.")  ||
        address.hasPrefix("fc")       ||   // IPv6 ULA (fc00::/8)
        address.hasPrefix("fd")            // IPv6 ULA (fd00::/8)
    }
}
