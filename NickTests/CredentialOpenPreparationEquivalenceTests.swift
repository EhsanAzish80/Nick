import Foundation
import XCTest
@testable import Nick

final class CredentialOpenPreparationEquivalenceTests: XCTestCase {
    private typealias Policy = CredentialAccessPolicy

    func testOrdinaryOpensNeverResolveCredentialIdentity() {
        var resolutions = 0
        for _ in 0..<10_000 {
            XCTAssertNil(Policy.prepareIdentityForOpen(store: nil) {
                resolutions += 1
                return .init(bundleID: nil, teamID: nil, signingValidated: false, isApplePlatform: false)
            })
        }
        XCTAssertEqual(resolutions, 0)
    }

    func testEverySensitiveStoreResolvesExactlyOnceAndPreservesIdentity() {
        let stores: [Policy.Store] = [.browserCookies, .browserLogins, .keychain, .sshPrivateKey,
            .cryptocurrencyWallet, .browserWallet, .cloudCredential, .messagingSession,
            .notesData, .walletPass, .passwordPrompt]
        for store in stores {
            var resolutions = 0
            let identity = Policy.ValidatedIdentity(bundleID: "net.whatsapp.WhatsApp", teamID: "57T9237FN3",
                signingValidated: true, isApplePlatform: false)
            let prepared = Policy.prepareIdentityForOpen(store: store) {
                resolutions += 1
                return identity
            }
            XCTAssertEqual(prepared, identity, store.rawValue)
            XCTAssertEqual(resolutions, 1, store.rawValue)
        }
    }

    func testEagerAndGatedCredentialDecisionsMatchAcrossOpenMatrix() {
        let paths = ["/Users/test/Documents/ordinary.txt",
            "/Users/test/Library/Containers/net.whatsapp.WhatsApp/Data/Library/Cookies/Cookies.binarycookies",
            "/Users/test/Library/Application Support/Google/Chrome/Default/Login Data",
            "/Users/test/.ssh/id_ed25519", "/Users/test/Library/Keychains/login.keychain-db"]
        let identities: [Policy.ValidatedIdentity] = [
            .init(bundleID: nil, teamID: nil, signingValidated: false, isApplePlatform: false),
            .init(bundleID: "net.whatsapp.WhatsApp", teamID: "57T9237FN3", signingValidated: true, isApplePlatform: false),
            .init(bundleID: "net.whatsapp.WhatsApp", teamID: "57T9237FN3", signingValidated: false, isApplePlatform: false),
            .init(bundleID: "com.ehsanazish.nick", teamID: "UXGW5V3BY6", signingValidated: true, isApplePlatform: false),
            .init(bundleID: "com.apple.security", teamID: "APPLE_PLATFORM", signingValidated: true, isApplePlatform: true)]
        var cases = 0
        for path in paths { for identity in identities {
            for read in [false, true] { for write in [false, true] { for regular in [false, true] {
                for strict in [false, true] { for allowed in [false, true] { for cachedThreat in [false, true] {
                    let store = regular && read ? Policy.sensitiveStore(at: path) : nil
                    let optimized = Policy.prepareIdentityForOpen(store: store) { identity }
                    func decision(_ actor: Policy.ValidatedIdentity?, gated: Bool) -> [Bool] {
                        let owns = store != nil && Policy.ownsStore(path: path, identity: actor)
                        let scanner = Policy.isNickBrowserScan(identity: actor, store: store, readOnly: read && !write)
                        let blockedCredential = (!gated || store != nil) && !allowed && !identity.isApplePlatform
                            && !owns && !scanner
                            && (store == .browserCookies || store == .browserLogins || store == .sshPrivateKey) && strict
                        let blocked = blockedCredential || (!allowed && cachedThreat)
                        return [owns, scanner, blockedCredential, blocked,
                            Policy.shouldEvaluateOpen(isRead: read, isRegularFile: regular,
                                isBlocked: blocked, isApprovedStorageMetadataRead: scanner)]
                    }
                    XCTAssertEqual(decision(identity, gated: false), decision(optimized, gated: true), path)
                    cases += 1
                } } }
            } } }
        } }
        XCTAssertEqual(cases, 1_600)
    }
}
