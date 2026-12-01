// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

enum LsofConnectionParser {
    static let arguments = ["-i", "-n", "-P", "-Ts", "-F", "pcfnPT"]

    static func parse(_ output: String) -> [NetworkConnectionInfo] {
        var records: [NetworkConnectionInfo] = []
        var pid: Int32?
        var command = ""
        var socket = SocketFields()

        // lsof emits the name, protocol and state in separate fields. The
        // descriptor or process boundary ends the record, irrespective of field order.
        for line in output.split(whereSeparator: \.isNewline) {
            let value = line.dropFirst()
            switch line.first {
            case "p", "f":
                if let record = socket.connection(pid: pid, command: command) { records.append(record) }
                socket = SocketFields()
                if line.first == "p" {
                    pid = Int32(value)
                    command = ""
                }
            case "c": command = String(value)
            case "n": socket.address = String(value)
            case "P": socket.transport = ConnectionProtocol(rawValue: String(value))
            case "T" where value.hasPrefix("ST="):
                socket.state = ConnectionState(rawString: String(value.dropFirst(3)))
            default: continue
            }
        }
        if let record = socket.connection(pid: pid, command: command) { records.append(record) }
        return records
    }

    private struct SocketFields {
        var address: String?
        var transport: ConnectionProtocol?
        var state: ConnectionState = .unknown

        func connection(pid: Int32?, command: String) -> NetworkConnectionInfo? {
            guard let pid, pid > 0, let transport, let address else { return nil }
            let ends = address.components(separatedBy: "->")
            guard ends.count <= 2, let local = Self.endpoint(ends[0]) else { return nil }
            let remote = ends.count == 2 ? Self.endpoint(ends[1]) : nil
            return NetworkConnectionInfo(
                id: UUID(), pid: pid, processName: command, transportProtocol: transport,
                localAddress: local.host, localPort: local.port,
                remoteAddress: remote?.host, remotePort: remote?.port,
                state: transport == .tcp ? state : .unknown
            )
        }

        private static func endpoint(_ text: String) -> (host: String, port: Int)? {
            guard let colon = text.lastIndex(of: ":") else { return nil }
            var host = text[..<colon]
            if host.first == "[", host.last == "]" { host = host.dropFirst().dropLast() }
            let port = text[text.index(after: colon)...]
            guard !host.isEmpty else { return nil }
            if port == "*" { return (String(host), 0) }
            guard let port = UInt16(port) else { return nil }
            return (String(host), Int(port))
        }
    }
}
