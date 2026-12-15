// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import XCTest
@testable import Nick

final class InterfaceModeTests: XCTestCase {

    private var defaults: UserDefaults!
    private var suiteName: String!

    override func setUp() {
        super.setUp()
        suiteName = "InterfaceModeTests-\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        super.tearDown()
    }

    func test_freshInstallStartsSimple() {
        InterfaceModeMigration.migrateIfNeeded(defaults: defaults)
        XCTAssertEqual(defaults.string(forKey: InterfaceMode.storageKey), InterfaceMode.simple.rawValue)
    }

    func test_userWhoTurnedOffSimpleAlertsKeepsAdvanced() {
        defaults.set(false, forKey: InterfaceModeMigration.legacySimpleAlertsKey)
        InterfaceModeMigration.migrateIfNeeded(defaults: defaults)
        XCTAssertEqual(defaults.string(forKey: InterfaceMode.storageKey), InterfaceMode.advanced.rawValue)
        XCTAssertNil(defaults.object(forKey: InterfaceModeMigration.legacySimpleAlertsKey))
    }

    func test_userWithSimpleAlertsOnStartsSimple() {
        defaults.set(true, forKey: InterfaceModeMigration.legacySimpleAlertsKey)
        InterfaceModeMigration.migrateIfNeeded(defaults: defaults)
        XCTAssertEqual(defaults.string(forKey: InterfaceMode.storageKey), InterfaceMode.simple.rawValue)
    }

    func test_existingChoiceIsNeverOverwritten() {
        defaults.set(InterfaceMode.advanced.rawValue, forKey: InterfaceMode.storageKey)
        defaults.set(true, forKey: InterfaceModeMigration.legacySimpleAlertsKey)
        InterfaceModeMigration.migrateIfNeeded(defaults: defaults)
        XCTAssertEqual(defaults.string(forKey: InterfaceMode.storageKey), InterfaceMode.advanced.rawValue)
        XCTAssertNil(defaults.object(forKey: InterfaceModeMigration.legacySimpleAlertsKey))
    }

    func test_toggleFlipsMode() {
        XCTAssertEqual(InterfaceMode.simple.toggled, .advanced)
        XCTAssertEqual(InterfaceMode.advanced.toggled, .simple)
    }
}

final class InterfaceModeRoutingTests: XCTestCase {
    func testIntegrityReviewOrderIsStableForEqualTimestamps() {
        let date = Date(timeIntervalSince1970: 100)
        let a = IntegrityViolation(path: "/synthetic/a", violationType: .created,
            expectedHash: nil, actualHash: "a", timestamp: date)
        let b = IntegrityViolation(path: "/synthetic/b", violationType: .created,
            expectedHash: nil, actualHash: "b", timestamp: date)
        XCTAssertEqual(IntegrityReviewGroup.group([b, a]).map(\.id), IntegrityReviewGroup.group([a, b]).map(\.id))
    }


    func test_advancedToSimpleKeepsEquivalentPage() {
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .overview), .home)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .smartScan), .scan)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .scan), .scan)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .alerts), .activity)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .quarantine), .activity)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .performance), .storage)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .settings), .settings)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .integrity), .integrity)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: .processes), .home)
        XCTAssertEqual(InterfaceModeRouting.simpleSection(for: nil), .home)
    }

    func test_simpleToAdvancedKeepsEquivalentPage() {
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .home), .overview)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .scan), .smartScan)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .activity), .alerts)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .protection), .settings)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .storage), .performance)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .settings), .settings)
        XCTAssertEqual(InterfaceModeRouting.advancedSection(for: .integrity), .integrity)
    }

    func test_simpleSidebarIncludesStoragePlusSettings() {
        XCTAssertEqual(SimpleSection.primary, [.home, .scan, .activity, .protection, .integrity, .storage])
        XCTAssertEqual(SimpleSection.allCases.count, 7)
    }

    func testStorageProductReferenceUsesJunkYardCleanerAppStoreListing() {
        XCTAssertEqual(StorageProductReference.name, "JunkYard Cleaner")
        XCTAssertEqual(
            StorageProductReference.appStoreURL.absoluteString,
            "https://apps.apple.com/app/junkyard-cleaner/id6759726421"
        )
    }
}
