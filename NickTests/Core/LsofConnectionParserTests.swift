// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class LsofConnectionParserTests: XCTestCase {
    func testReadsTCPStateAndProtocolAcrossDescriptorAndProcessBoundaries() {
        let output = """
        p101
        cworker
        f3
        PTCP
        n[::1]:48123->[::1]:443
        TST=ESTABLISHED
        TQR=0
        f4
        n*:80
        TST=LISTEN
        PTCP
        f5
        PUDP
        n127.0.0.1:5001
        p102
        cother
        f1
        n127.0.0.1:8000
        f2
        PTCP
        n127.0.0.1:8001
        """
        let records = LsofConnectionParser.parse(output)
        XCTAssertEqual(records.map(\.pid), [101, 101, 101, 102])
        XCTAssertEqual(records.map(\.transportProtocol), [.tcp, .tcp, .udp, .tcp])
        XCTAssertEqual(records.map(\.state), [.established, .listen, .unknown, .unknown])
        guard records.count == 4 else { return }
        XCTAssertEqual(records[0].localAddress, "::1")
        XCTAssertEqual(records[0].remoteAddress, "::1")
        XCTAssertEqual(records[0].remotePort, 443)
        XCTAssertEqual(records[1].localPort, 80)
        XCTAssertNil(records[1].remotePort)
        XCTAssertEqual(records[3].processName, "other")
    }
}
