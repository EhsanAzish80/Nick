import XCTest

final class MountedVolumeScansTests: XCTestCase {
    func testQueuedWorkerStaysCancelledWhenSamePathIsRemounted() throws {
        let mounts = MountedVolumeScans()
        let path = "/Volumes/Fixture"
        let first = try XCTUnwrap(mounts.register(path: path))
        XCTAssertNil(mounts.register(path: path))
        XCTAssertTrue(mounts.isCurrent(first))
        mounts.unmount(path: path)
        let next = try XCTUnwrap(mounts.register(path: path))
        XCTAssertNotEqual(first, next)
        XCTAssertFalse(mounts.isCurrent(first))
        XCTAssertTrue(mounts.isCurrent(next))
        XCTAssertNil(mounts.register(path: path))
    }

    func testSeparateVolumesAndSiblingPrefixesStayIndependent() throws {
        let mounts = MountedVolumeScans()
        let a = try XCTUnwrap(mounts.register(path: "/Volumes/A"))
        XCTAssertTrue(mounts.contains(filePath: a.path))
        XCTAssertTrue(mounts.contains(filePath: a.path + "/Folder/Item"))
        XCTAssertFalse(mounts.contains(filePath: "/Volumes/Archive/Item"))
        let b = try XCTUnwrap(mounts.register(path: "/Volumes/B"))
        mounts.unmount(path: a.path)
        XCTAssertFalse(mounts.isCurrent(a))
        XCTAssertTrue(mounts.isCurrent(b))
    }
    func testBlockedMetadataDoesNotBlockAdmissionAndUnmountCancelsPendingScan() throws {
        let mounts = MountedVolumeScans()
        let entered = expectation(description: "metadata entered")
        let drained = expectation(description: "worker drained")
        let release = DispatchSemaphore(value: 0)
        let queue = DispatchQueue(label: "mount-test")
        let mount = try XCTUnwrap(mounts.prepare(path: "/Volumes/Pending", on: queue,
            isEligible: { _ in
                entered.fulfill()
                _ = release.wait(timeout: .now() + 5)
                return true
            }, ready: { _ in XCTFail("Unmounted generation must not scan") }))
        wait(for: [entered], timeout: 2)
        XCTAssertFalse(mounts.contains(filePath: mount.path + "/file"))
        XCTAssertNil(mounts.prepare(path: mount.path, on: queue,
            isEligible: { _ in XCTFail("Duplicate validation"); return true }, ready: { _ in }))
        mounts.unmount(path: mount.path)
        XCTAssertFalse(mounts.isCurrent(mount))
        release.signal()
        queue.async { drained.fulfill() }
        wait(for: [drained], timeout: 2)
    }

    func testRemountDuringValidationOnlyAllowsTheNewGeneration() throws {
        let mounts = MountedVolumeScans()
        let queue = DispatchQueue(label: "mount-remount-test")
        let entered = expectation(description: "first metadata entered")
        let ready = expectation(description: "new generation ready")
        let release = DispatchSemaphore(value: 0)
        let first = try XCTUnwrap(mounts.prepare(path: "/Volumes/A", on: queue,
            isEligible: { _ in entered.fulfill(); _ = release.wait(timeout: .now() + 5); return true },
            ready: { _ in XCTFail("Stale generation scanned") }))
        wait(for: [entered], timeout: 2)
        mounts.unmount(path: first.path)
        let next = try XCTUnwrap(mounts.prepare(path: first.path, on: queue,
            isEligible: { _ in true }, ready: { mount in
                XCTAssertNotEqual(first, mount)
                XCTAssertTrue(mounts.contains(filePath: mount.path + "/file"))
                ready.fulfill()
            }))
        XCTAssertFalse(mounts.isCurrent(first))
        XCTAssertTrue(mounts.isCurrent(next))
        release.signal()
        wait(for: [ready], timeout: 2)
    }

    func testIneligibleVolumeIsNotTrackedAndCanBeRetried() throws {
        let mounts = MountedVolumeScans()
        let queue = DispatchQueue(label: "mount-rejection-test")
        let drained = expectation(description: "rejected metadata drained")
        let mount = try XCTUnwrap(mounts.prepare(path: "/Volumes/SMB", on: queue,
            isEligible: { _ in false }, ready: { _ in XCTFail("Network volume scanned") }))
        queue.async { drained.fulfill() }
        wait(for: [drained], timeout: 2)
        XCTAssertFalse(mounts.isCurrent(mount))
        XCTAssertFalse(mounts.contains(filePath: mount.path + "/file"))
        XCTAssertNotNil(mounts.register(path: mount.path))
    }
}
