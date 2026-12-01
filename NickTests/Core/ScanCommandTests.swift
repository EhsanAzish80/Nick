// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class ScanCommandTests: XCTestCase {
    func testLargeStdoutAndStderrCompleteWithoutMixingOutput() async throws {
        let expectedBytes = 512 * 1_024
        let output = try await ScanCommand.run("/bin/sh", arguments: [
            "-c", "/usr/bin/head -c 524288 /dev/zero >&2 && /usr/bin/head -c 524288 /dev/zero"
        ])
        XCTAssertEqual(output.utf8.count, expectedBytes)
    }

    func testExcessOutputAndNonzeroExitAreNotPartialSuccesses() async throws {
        do {
            _ = try await ScanCommand.run("/usr/bin/printf", arguments: ["123456"], maximumBytes: 5)
            XCTFail("Expected output limit")
        } catch let error as ScanCommand.Failure {
            XCTAssertEqual(error, .outputLimit)
        }
        do {
            _ = try await ScanCommand.run("/bin/sh", arguments: ["-c", "printf partial; exit 17"])
            XCTFail("Expected command failure")
        } catch let error as ScanCommand.Failure {
            XCTAssertEqual(error, .unsuccessful(17))
        }
    }

    func testTimeoutAndCancellationStopTheCommand() async throws {
        do {
            _ = try await ScanCommand.run("/bin/sleep", arguments: ["5"], timeout: .milliseconds(50))
            XCTFail("Expected timeout")
        } catch let error as ScanCommand.Failure {
            XCTAssertEqual(error, .timeout)
        }
        let task = Task { try await ScanCommand.run("/bin/sleep", arguments: ["5"]) }
        try await Task.sleep(for: .milliseconds(50))
        task.cancel()
        do { _ = try await task.value; XCTFail("Expected cancellation") }
        catch is CancellationError {}
    }

    func testInheritedOutputDescriptorDoesNotHoldScanOpenAfterExit() async throws {
        let result = try await ScanCommand.run("/bin/sh", arguments: ["-c", "/bin/sleep 1 & printf done"],
                                               timeout: .milliseconds(600))
        XCTAssertEqual(result, "done")
    }
}
