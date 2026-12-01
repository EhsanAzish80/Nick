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
}
