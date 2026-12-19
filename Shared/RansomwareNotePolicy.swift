import Darwin
import Foundation

/// Lexical normalization for kernel-supplied ES paths. Never constructs a file
/// URL (whose directory inference can call lstat) or follows a symlink.
enum ESCallbackPath {
    static func normalize(_ path: String) -> String {
        guard path.hasPrefix("/") else { return path }
        // Kernel paths normally have no dot segments or repeated separators.
        // Avoid component allocations unless the slow lexical pass is needed.
        var afterSlash = false
        var needsRewrite = false
        for byte in path.utf8 {
            if afterSlash && (byte == 47 || byte == 46) { needsRewrite = true; break }
            afterSlash = byte == 47
        }
        if !needsRewrite && !afterSlash { return path }
        var parts: [Substring] = []
        for part in path.split(separator: "/") {
            if part == "." { continue }
            if part == ".." { if !parts.isEmpty { parts.removeLast() }; continue }
            parts.append(part)
        }
        return "/" + parts.joined(separator: "/")
    }

    static func basename(_ path: String) -> String {
        String(path.split(separator: "/").last ?? "")
    }
}


struct ProcessInstanceIdentity: Codable, Equatable, Hashable, Sendable {
    let pid: Int32
    let startSeconds: UInt64
    let startMicroseconds: UInt64
    /// Kernel pid-version copied from the Endpoint Security audit token.
    /// Zero is retained for legacy callers that capture outside an ES message.
    let pidVersion: Int32
    let processGroupID: Int32
    let sessionID: UInt32

    init(
        pid: Int32,
        startSeconds: UInt64,
        startMicroseconds: UInt64,
        pidVersion: Int32 = 0,
        processGroupID: Int32 = 0,
        sessionID: UInt32 = 0
    ) {
        self.pid = pid
        self.startSeconds = startSeconds
        self.startMicroseconds = startMicroseconds
        self.pidVersion = pidVersion
        self.processGroupID = processGroupID
        self.sessionID = sessionID
    }

    static func capture(pid: Int32) -> Self? {
        guard pid > 1 else { return nil }
        var info = proc_bsdinfo()
        let size = proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, Int32(MemoryLayout<proc_bsdinfo>.size))
        guard size == MemoryLayout<proc_bsdinfo>.size else { return nil }
        return Self(
            pid: pid,
            startSeconds: info.pbi_start_tvsec,
            startMicroseconds: info.pbi_start_tvusec,
            pidVersion: 0,
            processGroupID: Int32(bitPattern: info.pbi_pgid),
            sessionID: 0
        )
    }
}

enum RansomwareTerminationPolicy {
    enum WriterResponse: Equatable {
        case observed
        case signalSent
        case unverifiedIdentity
        case signalFailed(Int32)

        var code: String {
            switch self {
            case .observed: "alert-only"
            case .signalSent: "kill-signal-sent"
            case .unverifiedIdentity: "termination-refused"
            case .signalFailed: "termination-failed"
            }
        }

        var detail: String {
            switch self {
            case .observed: "Recorded the behavior."
            case .signalSent: "Sent SIGKILL to the verified process."
            case .unverifiedIdentity: "Could not verify the original process. No signal was sent."
            case .signalFailed(let error): "The termination request failed (errno \(error))."
            }
        }
    }

    /// Behavioral evidence authorizes a response to the writer only. No file
    /// path is accepted here, including a shared interpreter or touched document.
    static func containWriter(
        pid: Int32, expected: ProcessInstanceIdentity?, auditToken: audit_token_t,
        sendKill: (audit_token_t) -> Int32 = { token in
            var token = token
            return proc_signal_with_audittoken(&token, SIGKILL)
        }
    ) -> WriterResponse {
        guard pid > 1, pid != getpid(), let expected, expected.pid == pid,
              auditToken.val.5 == UInt32(pid), expected.pidVersion != 0,
              auditToken.val.7 == UInt32(bitPattern: expected.pidVersion)
        else { return .unverifiedIdentity }
        // The kernel checks pidversion at signal delivery, including after an
        // exec or PID reuse while the original ES event was waiting in a queue.
        let error = sendKill(auditToken)
        if error == ESRCH { return .unverifiedIdentity }
        return error == 0 ? .signalSent : .signalFailed(error)
    }

    /// Developer-ID validation is performed off the ES authorization path.
    /// A copied Team ID or self-signed certificate never reaches this exemption.
    static func shouldTerminate(
        isBlockRecommendation: Bool,
        developerIDValidated: Bool,
        isApprovedDevelopmentBuild: Bool = false
    ) -> Bool {
        isBlockRecommendation && !developerIDValidated && !isApprovedDevelopmentBuild
    }

    static func maySignalKill(expected: ProcessInstanceIdentity?, current: ProcessInstanceIdentity?) -> Bool {
        guard let expected, let current else { return false }
        guard expected.pid == current.pid,
              expected.startSeconds == current.startSeconds,
              expected.startMicroseconds == current.startMicroseconds
        else { return false }
        // pidversion is authoritative when both identities came from ES. A
        // remediation-time proc snapshot cannot recover it, so zero means
        // unavailable rather than mismatch.
        return expected.pidVersion == 0 || current.pidVersion == 0
            || expected.pidVersion == current.pidVersion
    }
}

enum BrowserDownloadRenamePolicy {
    static func shouldIgnoreDestination(
        destination: String,
        developerIDValidated: Bool,
        teamID: String?,
        signingID: String?
    ) -> Bool {
        guard developerIDValidated,
              let teamID, let signingID,
              ["crdownload", "download", "part", "partial", "opdownload"]
                .contains((destination as NSString).pathExtension.lowercased()) else { return false }
        if teamID == "EQHXZ8M8AV" {
            return signingID == "com.google.Chrome" || signingID.hasPrefix("com.google.Chrome.")
        }
        if teamID == "APPLE_PLATFORM" {
            return signingID == "com.apple.Safari" || signingID.hasPrefix("com.apple.WebKit.")
        }
        return false
    }
}

/// Excludes validated Apple storage-maintenance actors whose normal work is a
/// stream of atomic renames. Identity validation happens before this policy;
/// a copied binary or process using one of these names does not qualify.
enum ScopedUpdaterRenamePolicy {
    enum StagedResourceDecision: String, CaseIterable {
        case shapeMismatch, validationUnavailable, wrongTeam, matched
    }

    /// Diagnose the existing exception without adding another source of trust.
    /// A missing team means validation did not produce one; it does not identify
    /// a certificate, copy-timing, or cache failure by itself.
    static func whatsAppStagedResourceDecision(actorIsAppleDitto: Bool,
                                               validatedBundleTeam: String?,
                                               source: String, destination: String) -> StagedResourceDecision {
        guard matchesWhatsAppStagedResourceRename(actorIsAppleDitto: actorIsAppleDitto,
            validatedBundleTeam: "57T9237FN3", source: source, destination: destination)
        else { return .shapeMismatch }
        guard let validatedBundleTeam else { return .validationUnavailable }
        return validatedBundleTeam == "57T9237FN3" ? .matched : .wrongTeam
    }

    static func matchesWhatsAppStagedResourceRename(actorIsAppleDitto: Bool,
                                                   validatedBundleTeam: String?,
                                                   source: String, destination: String) -> Bool {
        guard actorIsAppleDitto, validatedBundleTeam == "57T9237FN3",
              (source as NSString).deletingLastPathComponent == (destination as NSString).deletingLastPathComponent,
              (source as NSString).lastPathComponent.hasPrefix(".BC.T_"),
              (destination as NSString).pathExtension == "mom" else { return false }
        let p = URL(fileURLWithPath: destination).standardizedFileURL.pathComponents
        return p.count > 12 && p[1] == "Users"
            && p[3...7].elementsEqual(["Library", "Caches", "net.whatsapp.WhatsApp", "org.sparkle-project.Sparkle", "Installation"])
            && !p[8].isEmpty && p[9...10].elementsEqual(["WhatsApp.app", "Contents"])
            && p.contains("Resources") && p.contains(where: { $0.hasSuffix(".momd") })
    }
    // Sparkle may still be assembling the bundle. In that case require
    // the exact signed parent image captured at exec, never just its name.
    static func isStagedUpdaterParent(path: String, team: String?, validated: Bool) -> Bool {
        let root = "/Applications/WhatsApp.app/Contents/Frameworks/"
        let plugin = "WAAppKitBridge.framework/Versions/A/PlugIns/MacPlugin.bundle/Contents/Frameworks/"
        let helper = "Sparkle.framework/Versions/B/Autoupdate"
        return validated && team == "57T9237FN3" && (path == root + helper || path == root + plugin + helper)
    }

    static func matchesWhatsAppResourceRename(
        actorIsAppleDitto: Bool, updaterValidated: Bool, updaterPath: String,
        updaterTeamID: String?, source: String, destination: String
    ) -> Bool {
        let root = "/Applications/WhatsApp.app/Contents/"
        guard actorIsAppleDitto, updaterValidated, updaterTeamID == "57T9237FN3",
              updaterPath.hasPrefix(root + "Frameworks/Sparkle.framework/Versions/"),
              updaterPath.hasSuffix("/Autoupdate"),
              (destination as NSString).pathExtension.lowercased() == "mom" else { return false }
        return [source, destination].allSatisfy {
            URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path.hasPrefix(root)
        }
    }

    static func pythonBytecode(source: String, destination: String) -> Bool {
        guard destination.hasSuffix(".pyc"), destination.contains(".cpython-"),
              destination.contains("/__pycache__/") || destination.contains("/pycache/"),
              source.hasPrefix(destination + ".") else { return false }
        let nonce = source.dropFirst(destination.count + 1)
        return (1...20).contains(nonce.count) && nonce.allSatisfy { $0.isASCII && $0.isNumber }
    }

    static func matchesCodexSessionCompression(
        developerIDValidated: Bool, teamID: String?, signingID: String?,
        source: String, destination: String
    ) -> Bool {
        guard developerIDValidated, teamID == "2DC432GLL2", signingID == "codex" else { return false }
        let src = URL(fileURLWithPath: source).standardizedFileURL
        let dst = URL(fileURLWithPath: destination).standardizedFileURL
        let parent = src.deletingLastPathComponent()
        let parts = parent.pathComponents
        guard parent == dst.deletingLastPathComponent(), parts.count == 8,
              parts[4] == "sessions",
              (parts[1] == "Users" && parts[3] == ".codex") ||
                (parts[1] == "Volumes" && parts[3] == "codex" &&
                 src.lastPathComponent.hasPrefix("rollout-compress-locked-") &&
                 UUID(uuidString: String(dst.lastPathComponent.dropLast(10).suffix(36))) != nil),
              parts[5].count == 4, parts[6].count == 2, parts[7].count == 2,
              parts[5...7].allSatisfy({ $0.allSatisfy(\.isNumber) }),
              src.lastPathComponent.hasPrefix("rollout-compress-"), src.pathExtension == "tmp",
              dst.lastPathComponent.hasPrefix("rollout-"), dst.lastPathComponent.hasSuffix(".jsonl.zst")
        else { return false }
        return true
    }

    static func matchesOpenAISparkleRename(
        processPath: String, signingID: String?, teamID: String?,
        source: String, destination: String
    ) -> Bool {
        guard teamID == "2DC432GLL2" else { return false }
        let sparkleSuffix: String
        switch signingID {
        case "Autoupdate": sparkleSuffix = "/Autoupdate"
        case "org.sparkle-project.Sparkle.Updater":
            sparkleSuffix = "/Updater.app/Contents/MacOS/Updater"
        default: return false
        }
        return ["/Applications/ChatGPT.app", "/Applications/Codex.app"].contains { app in
            let framework = app + "/Contents/Frameworks/Sparkle.framework/Versions/"
            guard processPath.hasPrefix(framework), processPath.hasSuffix(sparkleSuffix) else { return false }
            let root = app + "/Contents/"
            return [source, destination].allSatisfy { path in
                URL(fileURLWithPath: path).resolvingSymlinksInPath().standardizedFileURL.path
                    .hasPrefix(root)
            }
        }
    }
}

/// Four aggregate counters, with no PID/path keys or per-event history. This is
/// diagnostic evidence only and never decides whether a rename is protected.
final class UpdaterRenameDiagnostics: @unchecked Sendable {
    private let lock = NSLock()
    private var counts: [ScopedUpdaterRenamePolicy.StagedResourceDecision: UInt64] = [:]

    func record(_ decision: ScopedUpdaterRenamePolicy.StagedResourceDecision) {
        lock.withLock {
            let count = counts[decision, default: 0]
            counts[decision] = count == UInt64.max ? count : count + 1
        }
    }

    func snapshot() -> [String: UInt64] {
        lock.withLock {
            Dictionary(uniqueKeysWithValues: ScopedUpdaterRenamePolicy.StagedResourceDecision.allCases.map {
                ($0.rawValue, counts[$0, default: 0])
            })
        }
    }
}

enum AppleSyncRenamePolicy {
    static func isCacheFinalization(platform: Bool, signer: String?, source: String, destination: String) -> Bool {
        guard platform, let signer, ![source, destination].contains(where: {
            $0.contains("/../") || $0.contains("/./") || $0.contains("//")
        }) else { return false }
        let src = source as NSString, dst = destination as NSString
        let name = dst.lastPathComponent
        let parent = dst.deletingLastPathComponent
        let sameFolder = src.deletingLastPathComponent == parent
        let p = destination.split(separator: "/")
        switch signer {
        case "com.apple.bird":
            // Finalize only generated names in the same user's private import area.
            // The caller requires a new regular destination; content evidence still wins.
            guard let user = fileProviderStagingUser(source),
                  parent == "/Users/\(user)/Library/Application Support/CloudDocs/session/i",
                  name.hasSuffix(".stringsdata") else { return false }
            let stem = name.dropLast(".stringsdata".count)
            return (7...32).contains(stem.count)
                && stem.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
        case "com.apple.installd":
            return p.count > 8 && p.prefix(3).elementsEqual(["Library","InstallerSandboxes",".PKInstallSandboxManager"])
                && p[3].hasSuffix(".activeSandbox") && UUID(uuidString: String(p[3].dropLast(".activeSandbox".count))) != nil
                && p[4...7].elementsEqual(["Root","Applications","Xcode.app","Contents"])
                && source.hasSuffix(".dylib") && destination == source + ".patch"
        case "com.apple.fileproviderd":
            guard let user = fileProviderStagingUser(source), p.count == 9,
                  p.prefix(6).elementsEqual(["Users", Substring(user), "Library", "Mobile Documents",
                    "57T9237FN3~net~whatsapp~WhatsApp", "Accounts"]) else { return false }
            return p[6].allSatisfy(\.isNumber) && p[7] == "backup" && p[8] == "UserDefaults.plist.enc"
        case "com.apple.rsync":
            let suffix = src.lastPathComponent.dropFirst(name.count + 2)
            return sameFolder && p.contains("node_modules") && name.hasSuffix(".d.cts")
                && src.lastPathComponent.hasPrefix("." + name + ".")
                && suffix.count == 10 && suffix.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
        case "com.apple.cloudphotod":
            let a = source.split(separator: "/")
            return a.count == 9 && a[0] == "Users" && a[2...5].elementsEqual(["Library","Caches","CloudKit","com.apple.cloudphotod"])
                && a[6].count == 40 && a[6].allSatisfy(\.isHexDigit) && a[7] == "Assets"
                && parent == "/Users/\(a[1])/Pictures/Photos Library.photoslibrary/resources/cpl/cloudsync.noindex/storage/tmp"
                && name.hasPrefix("MediaMetaData_") && name.hasSuffix(".cplunknown")
        case "com.apple.nanotimekitd", "com.apple.NTKFaceSnapshotService", "com.apple.clockface",
             "com.apple.ClockFacePosters.SimpleClockPosterExtension":
            guard p.count > 9, p[0] == "Users", p[2...5].elementsEqual(["Library","Developer","CoreSimulator","Devices"]),
                  UUID(uuidString: String(p[6])) != nil, p[7] == "data", name.hasSuffix(".cpbitmap"),
                  src.lastPathComponent.suffix(6).allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }) else { return false }
            let prefix = signer == "com.apple.nanotimekitd" ? "." + name : name
            guard src.lastPathComponent.hasPrefix(prefix + "."), src.lastPathComponent.count == prefix.count + 7 else { return false }
            let root = "/" + p.prefix(8).joined(separator: "/")
            if signer == "com.apple.nanotimekitd" {
                return sameFolder && parent == root + "/Library/Caches/NanoTimeKit/GallerySnapshots"
            }
            guard parent == root + "/Library/Caches/MappedImageCache/com.apple.ClockKitUI.configurableHands" else { return false }
            if src.deletingLastPathComponent == root + "/tmp" { return true }
            let app = src.deletingLastPathComponent as NSString
            return app.lastPathComponent == "tmp" && UUID(uuidString: (app.deletingLastPathComponent as NSString).lastPathComponent) != nil
                && (app.deletingLastPathComponent as NSString).deletingLastPathComponent == root + "/Containers/Data/Application"
        default: return false
        }
    }

    // Match raw ES paths. Never normalize traversal or accept another sandbox.
    static func isSDKStubFinalization(
        platform: Bool, signer: String?, creation: Bool, regular: Bool, source: String, destination: String
    ) -> Bool {
        guard platform, signer == "com.apple.system_installd", creation, regular,
              destination.hasSuffix(".tbd"),
              let slash = destination.lastIndex(of: "/") else { return false }
        let directory = destination[...slash]
        guard source.hasPrefix(directory),
              source.dropFirst(directory.count).wholeMatch(of: #/\.BC\.T_[A-Za-z0-9]{6}/#) != nil,
              destination[destination.index(after: slash)...].wholeMatch(of: #/lib[A-Za-z0-9_+.-]+\.tbd/#) != nil
        else { return false }
        let root = "/Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager-SystemSoftware/"
        guard directory.hasPrefix(root) else { return false }
        let relative = directory.dropFirst(root.count)
        guard UUID(uuidString: String(relative.prefix(36))) != nil else { return false }
        return relative.dropFirst(36).wholeMatch(
            of: #/\.activeSandbox/Root/Library/Developer/CommandLineTools/SDKs/MacOSX[0-9]{1,2}\.[0-9]{1,2}\.sdk/usr/lib//#
        ) != nil
    }

    static func isRoutineMaintenanceRename(
        isPlatformBinary: Bool, signingID: String?, source: String, destination: String
    ) -> Bool {
        guard isPlatformBinary else { return false }
        func canonicalPath(_ path: String) -> String {
            let resolved = URL(fileURLWithPath: path).standardizedFileURL.path
            return resolved.hasPrefix("/var/") ? "/private" + resolved : resolved
        }
        let source = canonicalPath(source)
        let destination = canonicalPath(destination)
        let suffix = (destination as NSString).pathExtension.lowercased()
        switch signingID {
        case "com.apple.logd":
            let root = "/private/var/db/diagnostics/"
            return suffix == "tracev3" && source.hasPrefix(root) && destination.hasPrefix(root)
        case "com.apple.system_installd":
            if isSystemIconInstallation(source, destination) { return true }
            let root = "/Applications/Xcode.app/Contents/"
            return suffix == "icns" && source.hasPrefix(root) && destination.hasPrefix(root)
        case "com.apple.mds_stores":
            return ["/.Spotlight-V100/", "/System/Volumes/Data/.Spotlight-V100/"]
                .contains { source.hasPrefix($0) && destination.hasPrefix($0) }
        case "com.apple.bird", "com.apple.cloudd":
            if signingID == "com.apple.bird", isCloudDocsStagingTransfer(source, destination) { return true }
            return ["map", "meta"].contains(suffix) && sameUserMaintenanceDirectory(
                source, destination, directory: "Library/Application Support/CloudDocs"
            )
        case "com.apple.fileproviderd":
            if isCloudBackupHydration(source, destination) { return true }
            if isNextBuildStagingTransfer(source, destination) { return true }
            return suffix == "meta" && sameUserMaintenanceDirectory(
                source, destination, directory: "Library/Application Support/FileProvider"
            )
        case "com.apple.geod":
            if isSimulatorGeoServicesRefresh(source, destination, suffix: suffix) { return true }
            let src = URL(fileURLWithPath: source).pathComponents
            guard src.count == 9, src[1] == "Users", src[3...7].elementsEqual(["Library", "Containers", "com.apple.geod", "Data", "tmp"]),
                  UUID(uuidString: src[8]) != nil else { return false }
            let root = "/Users/\(src[2])/Library/Caches/GeoServices/"
            let expected = suffix == "styl" ? "Resources" : (["iconconfigpack", "icondatapack"].contains(suffix) ? "RegionalResources" : "")
            return !expected.isEmpty && (destination as NSString).deletingLastPathComponent == root + expected
        case "com.apple.mobileassetd":
            return isHostAssetFinalization(source, destination)
                || isSimulatorMaintenance(source, destination, asset: true)
        case "com.apple.springboard":
            return isSimulatorMaintenance(source, destination, asset: false)
        case "com.apple.parsec-fbf":
            return suffix == "processing" && sameUserMaintenanceDirectory(
                source, destination, directory: "Library/Caches/com.apple.parsec-fbf"
            )
        default:
            return false
        }
    }

    private static func isSimulatorGeoServicesRefresh(_ source: String, _ destination: String, suffix: String) -> Bool {
        let p = ["/"] + source.split(separator: "/").map(String.init)
        guard p.count == 11, p[1] == "Users", !p[2].isEmpty,
              p[3...6].elementsEqual(["Library", "Developer", "CoreSimulator", "Devices"]),
              UUID(uuidString: p[7]) != nil, p[8] == "data", p[9] == "tmp",
              UUID(uuidString: p[10]) != nil else { return false }
        let folder = suffix == "styl" ? "Resources"
            : (["iconconfigpack", "icondatapack"].contains(suffix) ? "RegionalResources" : "")
        guard !folder.isEmpty else { return false }
        let root = "/" + p[1...8].joined(separator: "/") + "/Library/Caches/GeoServices/"
        return (destination as NSString).deletingLastPathComponent == root + folder
    }

    private static func isSystemIconInstallation(_ source: String, _ destination: String) -> Bool {
        let root = "/Library/Apple/System/Library/InstallerSandboxes/.PKInstallSandboxManager-SystemSoftware/"
        guard source.hasPrefix(root), destination.hasPrefix(root),
              (source as NSString).deletingLastPathComponent == (destination as NSString).deletingLastPathComponent,
              (source as NSString).lastPathComponent.hasPrefix(".BC.T_"),
              (destination as NSString).pathExtension == "icns" else { return false }
        let relative = String(destination.dropFirst(root.count)).split(separator: "/").map(String.init)
        guard let sandbox = relative.first, sandbox.hasSuffix(".activeSandbox"),
              UUID(uuidString: String(sandbox.dropLast(".activeSandbox".count))) != nil else { return false }
        return relative.dropFirst().dropLast().elementsEqual([
            "Root", "System", "Library", "CoreServices", "CoreTypes.bundle", "Contents", "Library",
            "MobileDevices.bundle", "Contents", "Resources"
        ])
    }

    private static func fileProviderStagingUser(_ source: String) -> String? {
        let p = URL(fileURLWithPath: source).pathComponents
        guard p.count == 11, p[1] == "Users",
              p[3...5].elementsEqual(["Library", "Application Support", "FileProvider"]),
              UUID(uuidString: p[6]) != nil, p[7...9].elementsEqual(["wharf", "wharf", "propagate"]),
              !p[10].isEmpty, p[10].allSatisfy(\.isNumber) else { return nil }
        return p[2]
    }

    private static func isCloudBackupHydration(_ source: String, _ destination: String) -> Bool {
        guard let user = fileProviderStagingUser(source) else { return false }
        let root = "/Users/\(user)/Library/Mobile Documents/57T9237FN3~net~whatsapp~WhatsApp/Accounts/"
        guard destination.hasPrefix(root) else { return false }
        let p = String(destination.dropFirst(root.count)).split(separator: "/").map(String.init)
        return p.count == 3 && !p[0].isEmpty && p[0].allSatisfy(\.isNumber)
            && p[1] == "backup"
            && ["ExtChatDatabase.sqlite.enc", "BackedUpStorageDatabase.sqlite.enc"].contains(p[2])
    }

    private static func isHostAssetFinalization(_ source: String, _ destination: String) -> Bool {
        let root = "/System/Library/AssetsV2/"
        guard (source as NSString).deletingLastPathComponent == root + "staging",
              destination.hasPrefix(root) else { return false }
        let parts = destination.dropFirst(root.count).split(separator: "/").map(String.init)
        guard parts.count == 2, parts[0].hasPrefix("com_apple_MobileAsset_"),
              parts[0].count > "com_apple_MobileAsset_".count,
              (parts[1] as NSString).pathExtension == "asset" else { return false }
        let hash = (parts[1] as NSString).deletingPathExtension
        return hash.count == 40 && hash.allSatisfy(\.isHexDigit)
            && (source as NSString).lastPathComponent == parts[0] + "." + hash
    }

    private static func isSimulatorMaintenance(_ source: String, _ destination: String, asset: Bool) -> Bool {
        let p = URL(fileURLWithPath: source).pathComponents
        guard p.count > 7, p[1] == "Users", p[3] == "Library", p[4] == "Developer" else { return false }
        let dataIndex: Int
        if p.count > 8, p[5...6].elementsEqual(["CoreSimulator", "Devices"]),
           UUID(uuidString: p[7]) != nil, p[8] == "data" {
            dataIndex = 8
        } else if !asset, p[5] == "XCTestDevices", UUID(uuidString: p[6]) != nil, p[7] == "data" {
            // XCTest creates its own device root; only SpringBoard cache
            // finalization qualifies, never generic assets or device activity.
            dataIndex = 7
        } else { return false }
        let root = "/" + p[1...dataIndex].joined(separator: "/") + "/"
        guard destination.hasPrefix(root) else { return false }
        if !asset {
            let name = (destination as NSString).lastPathComponent
            return (source as NSString).deletingLastPathComponent == root + "tmp"
                && (source as NSString).lastPathComponent.hasPrefix(name + ".")
                && (destination as NSString).pathExtension == "cpbitmap"
                && destination.hasPrefix(root + "Library/Caches/MappedImageCache/com.apple.springboard-")
        }
        let assets = root + "private/var/MobileAsset/AssetsV2/"
        guard source.hasPrefix(assets + "staging/"), destination.hasPrefix(assets),
              (source as NSString).deletingLastPathComponent == assets + "staging" else { return false }
        let relative = String(destination.dropFirst(assets.count)).split(separator: "/").map(String.init)
        if relative.count == 2, relative[0] == "com_apple_MobileAsset_ActivityChallengeAssets",
           relative[1].hasSuffix(".asset") {
            let digest = relative[1].dropLast(6)
            return digest.count == 40 && digest.allSatisfy(\.isHexDigit)
                && source == assets + "staging/" + relative[0] + "." + digest
        }
        guard relative.count == 3, relative[0].hasPrefix("com_apple_MobileAsset_"),
              relative[1] == "purpose_auto", relative[2].hasSuffix(".asset") else { return false }
        let hash = String(relative[2].dropLast(".asset".count))
        let prefix = relative[0] + "." + hash + ".auto."
        let staged = (source as NSString).lastPathComponent
        return hash.count == 40 && hash.allSatisfy(\.isHexDigit)
            && staged.hasPrefix(prefix) && UUID(uuidString: String(staged.dropFirst(prefix.count))) != nil
    }

    private static func isNextBuildStagingTransfer(_ source: String, _ destination: String) -> Bool {
        let parts = URL(fileURLWithPath: source).pathComponents
        guard parts.count == 11, parts[1] == "Users",
              parts[3...5].elementsEqual(["Library", "Application Support", "FileProvider"]),
              UUID(uuidString: parts[6]) != nil,
              parts[7...9].elementsEqual(["wharf", "wharf", "propagate"]),
              !parts[10].isEmpty, parts[10].allSatisfy(\.isNumber) else { return false }
        let root = "/Users/\(parts[2])/Documents/"
        guard destination.hasPrefix(root), (destination as NSString).pathExtension == "rsc" else { return false }
        let relative = String(destination.dropFirst(root.count))
        // File Provider hydrates generated Next.js output through its private
        // numeric staging slots. Do not exempt arbitrary document renames.
        return relative.contains("/.next/server/app/")
    }

    private static func isCloudDocsStagingTransfer(_ source: String, _ destination: String) -> Bool {
        let parts = URL(fileURLWithPath: source).pathComponents
        guard parts.count > 3, parts[1] == "Users" else { return false }
        let library = "/Users/\(parts[2])/Library/"
        let fileProvider = library + "Application Support/FileProvider/"
        let cloud = library + "Application Support/CloudDocs/session/"
        if source.hasPrefix(fileProvider) {
            let relative = String(source.dropFirst(fileProvider.count)).split(separator: "/").map(String.init)
            if relative.count == 5, UUID(uuidString: relative[0]) != nil,
               relative[1...3].elementsEqual(["wharf", "wharf", "propagate"]),
               !relative[4].isEmpty, relative[4].allSatisfy(\.isNumber),
               (destination as NSString).deletingLastPathComponent == cloud + "i",
               (["pcm", "flat", "meta", "dia"].contains((destination as NSString).pathExtension)
                || isCloudDocsPythonStagingName(destination)) { return true }
        }
        // A downloaded item moves from CloudDocs' private staging slot to
        // the same user's iCloud provider DownloadStage, preserving its name.
        let download = library + "Group Containers/group.com.apple.iCloudDrive/File Provider Storage/DownloadStage/"
        let name = (destination as NSString).lastPathComponent
        return name.hasPrefix("content-") && source == cloud + "d/" + name + "/item"
            && (destination as NSString).deletingLastPathComponent + "/" == download
    }

    private static func isCloudDocsPythonStagingName(_ destination: String) -> Bool {
        // Observed iCloud import: private numeric provider slot -> session/i/f5a7f53.py.
        // The caller already requires verified Apple bird and same-user staging.
        let name = (destination as NSString).lastPathComponent
        guard name.hasSuffix(".py") else { return false }
        let stem = name.dropLast(3)
        return (7...32).contains(stem.count)
            && stem.utf8.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    private static func sameUserMaintenanceDirectory(
        _ source: String, _ destination: String, directory: String
    ) -> Bool {
        let parts = URL(fileURLWithPath: source).pathComponents
        guard parts.count > 3, parts[1] == "Users" else { return false }
        let root = "/Users/\(parts[2])/\(directory)/"
        return source.hasPrefix(root) && destination.hasPrefix(root)
    }

    static func displayRole(signingID: String?) -> String? {
        switch signingID {
        case "com.apple.bird": return "iCloud Drive (bird)"
        case "com.apple.cloudd": return "iCloud Drive (cloudd)"
        case "com.apple.fileproviderd": return "File Provider (fileproviderd)"
        case "com.apple.mds_stores": return "Spotlight indexing (mds_stores)"
        case "com.apple.geod": return "Apple Maps data (geod)"
        case "com.apple.mobileassetd": return "Simulator asset service"
        case "com.apple.springboard": return "Simulator SpringBoard"
        case "com.apple.parsec-fbf": return "Apple system data (parsec-fbf)"
        default:
            guard let signingID,
                  signingID.hasPrefix("com.apple.FileProvider.")
                    || signingID.hasPrefix("com.apple.fileprovider.") else { return nil }
            return "File Provider extension"
        }
    }
}

enum DevelopmentBuildRansomwarePolicy {
    private static let buildArtifactExtensions: Set<String> = [
        "a", "cmake", "d", "dylib", "make", "ninja_deps", "ninja_log",
        "o", "obj", "pch", "swiftdeps", "swiftmodule", "tmp"
    ]

    static func isAlertOnly(
        processPath: String,
        destination: String,
        repositoryRoot: String?,
        actorValidated: Bool
    ) -> Bool {
        guard let repositoryRoot,
              buildArtifactExtensions.contains((destination as NSString).pathExtension.lowercased()),
              actorValidated || isHomebrewCellarExecutable(processPath) else { return false }
        let root = URL(fileURLWithPath: repositoryRoot).standardizedFileURL.path
        let path = URL(fileURLWithPath: destination).standardizedFileURL.path
        return path == root || path.hasPrefix(root + "/")
    }

    private static func isHomebrewCellarExecutable(_ path: String) -> Bool {
        let normalized = URL(fileURLWithPath: path).standardizedFileURL.path
        return normalized.hasPrefix("/opt/homebrew/Cellar/")
            || normalized.hasPrefix("/usr/local/Cellar/")
    }
}

/// Conservative filename policy for ransomware-note detection.
///
/// Common developer files such as README.md, recovery headers, YARA rules, and
/// Nick's own RansomwareDetector source must never be treated as ransom notes.
/// A filename is suspicious only when it is a document-like file whose stem
/// contains a strong, explicit decryption phrase.
enum RansomwareNotePolicy {
    private static let noteExtensions: Set<String> = [
        "txt", "md", "html", "htm", "hta", "rtf",
    ]

    // Keep detector policy phrases out of shipped Mach-O string tables. The
    // bundled signed YARA rules remain the canonical human-readable source.
    private static let encodedStrongPhrases = [
        "cmVhZG1lX2RlY3J5cHQ=", "cmVhZF9tZV9kZWNyeXB0",
        "ZGVjcnlwdF9pbnN0cnVjdGlvbnM=", "ZGVjcnlwdGlvbl9pbnN0cnVjdGlvbnM=",
        "aG93X3RvX2RlY3J5cHQ=", "aG93dG9fZGVjcnlwdA==", "aGVscF9kZWNyeXB0",
        "cmVzdG9yZV95b3VyX2ZpbGVz", "cmVjb3Zlcl95b3VyX2ZpbGVz",
        "eW91cl9maWxlc19hcmVfZW5jcnlwdGVk", "ZmlsZXNfYXJlX2VuY3J5cHRlZA==",
        "cmFuc29tX25vdGU=",
    ]

    private static let strongPhrases: [String] = encodedStrongPhrases.compactMap {
        Data(base64Encoded: $0).flatMap { String(data: $0, encoding: .utf8) }
    }

    static func matches(filename: String) -> Bool {
        let url = URL(fileURLWithPath: filename)
        guard noteExtensions.contains(url.pathExtension.lowercased()) else {
            return false
        }

        let stem = url.deletingPathExtension().lastPathComponent.lowercased()
        let normalized = stem
            .replacingOccurrences(
                of: #"[^a-z0-9]+"#,
                with: "_",
                options: .regularExpression
            )
            .trimmingCharacters(in: CharacterSet(charactersIn: "_"))

        return strongPhrases.contains { phrase in
            normalized == phrase
                || normalized.hasPrefix(phrase + "_")
                || normalized.hasSuffix("_" + phrase)
        }
    }
}

/// Recognises renames that give a file a new, uncommon extension — the
/// signature of rename-based ransomware — while ignoring atomic saves,
/// download completion, and routine format conversions.
enum RansomwareRenamePolicy {
    /// Xcode clang finalizes CMake dependency files by removing a generated
    /// nonce from the temporary name. Caller must also observe a recent create
    /// by this actor and regular files before using this extension classification.
    static func isClangDependencyFinalization(
        isValidPlatformBinary: Bool, signingID: String?, teamID: String?,
        processPath: String, source: String, destination: String
    ) -> Bool {
        // Endpoint Security can omit the team token for Apple platform clang.
        // If the kernel supplies a team, it must match the expected Xcode team.
        guard isValidPlatformBinary, signingID == "com.apple.clang",
              processPath == "/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin/clang",
              teamID == nil || teamID == "59GAB85EFG",
              source.hasSuffix(".d.tmp"), destination.hasSuffix(".o.d"),
              source.hasPrefix("/"), destination.hasPrefix("/"),
              ESCallbackPath.normalize(source) == source,
              ESCallbackPath.normalize(destination) == destination else { return false }

        let sourcePath = source as NSString
        let destinationPath = destination as NSString
        let directory = destinationPath.deletingLastPathComponent as NSString
        let target = directory.lastPathComponent
        guard sourcePath.deletingLastPathComponent == directory as String,
              ESCallbackPath.basename(directory.deletingLastPathComponent) == "CMakeFiles",
              target.hasSuffix(".dir"), target.count > ".dir".count else { return false }

        let finalName = destinationPath.lastPathComponent
        guard finalName.hasSuffix(".o.d"), !finalName.hasPrefix(".") else { return false }
        let objectName = finalName.dropLast(".d".count)
        let inputName = objectName.dropLast(".o".count)
        let inputExtension = (String(inputName) as NSString).pathExtension.lowercased()
        guard ["c", "cc", "cpp", "cxx", "c++", "m", "mm", "s"].contains(inputExtension) else { return false }

        let temporaryName = sourcePath.lastPathComponent
        let prefix = objectName + "-"
        let suffix = ".d.tmp"
        guard temporaryName.hasPrefix(prefix), temporaryName.hasSuffix(suffix),
              temporaryName.utf8.count == prefix.utf8.count + 8 + suffix.utf8.count else { return false }
        let nonce = temporaryName.utf8.dropFirst(prefix.utf8.count).dropLast(suffix.utf8.count)
        return nonce.allSatisfy { (48...57).contains($0) || (97...102).contains($0) }
    }

    /// Gradle restores the same class name from its transaction stash after a
    /// failed incremental compile. This classifies extension changes only:
    /// callers still evaluate canaries and encrypted replacement evidence.
    static func isGradleClassRollback(source: String, destination: String) -> Bool {
        guard source.hasPrefix("/"), destination.hasPrefix("/"),
              ESCallbackPath.normalize(source) == source,
              ESCallbackPath.normalize(destination) == destination else { return false }
        let src = source.split(separator: "/").map(String.init)
        let dst = destination.split(separator: "/").map(String.init)
        guard src.count >= 7 else { return false }
        let build = Array(src.dropLast(5))
        let transaction = Array(src.suffix(5))
        guard build.last == "build", transaction[0] == "tmp",
              transaction[2] == "compileTransaction", transaction[3] == "stash-dir",
              dst.starts(with: build) else { return false }
        let output = Array(dst.dropFirst(build.count))
        guard let name = output.last, name.hasSuffix(".class"),
              (transaction[4] as NSString).deletingPathExtension == name else { return false }
        let suffix = (transaction[4] as NSString).pathExtension
        guard suffix.hasPrefix("uniqueId") else { return false }
        let number = suffix.dropFirst("uniqueId".count)
        guard !number.isEmpty, number.count <= 10,
              number.utf8.allSatisfy({ (48...57).contains($0) }) else { return false }
        func compileTask(sourceSet: String, suffix: String) -> String? {
            guard !sourceSet.isEmpty, sourceSet.count <= 64,
                  sourceSet.utf8.allSatisfy({ (48...57).contains($0) || (65...90).contains($0)
                      || (97...122).contains($0) || $0 == 95 }) else { return nil }
            return "compile" + sourceSet.prefix(1).uppercased() + sourceSet.dropFirst() + suffix
        }
        if output.count >= 6, output[0] == "intermediates", output[1] == "javac",
           output[3] == transaction[1], output[4] == "classes" {
            return compileTask(sourceSet: output[2], suffix: "JavaWithJavac") == transaction[1]
        }
        if output.count >= 4, output[0] == "classes", output[1] == "java" {
            let task = output[2] == "main" ? "compileJava"
                : compileTask(sourceSet: output[2], suffix: "Java")
            return task == transaction[1]
        }
        return false
    }

    /// The extension a rename introduces, or `nil` when the rename is routine.
    static func introducedExtension(source: String, destination: String) -> String? {
        let sourceName = (source as NSString).lastPathComponent
        let destinationName = (destination as NSString).lastPathComponent
        guard !destinationName.hasPrefix(".") else { return nil }

        let sourceExtension = (sourceName as NSString).pathExtension.lowercased()
        let destinationExtension = (destinationName as NSString).pathExtension.lowercased()
        let destinationStemExtension = ((destinationName as NSString)
            .deletingPathExtension as NSString).pathExtension.lowercased()
        if destinationExtension == "class", sourceName.contains(".class.uniqueId"),
           isGradleClassRollback(source: source, destination: destination) { return nil }
        // Finalising a temporary path by removing exactly one suffix is an
        // atomic-save shape even when a helper such as `mv` performs the
        // rename for the writer (`archive.tar.zst.tmp` -> `archive.tar.zst`).
        // Content replacement evidence is evaluated separately by
        // BehaviorTracker and still overrides this path-only exemption.
        let sourceWithoutTemporarySuffix = (source as NSString).deletingPathExtension
        if temporaryExtensions.contains(sourceExtension),
           ESCallbackPath.normalize(sourceWithoutTemporarySuffix)
               == ESCallbackPath.normalize(destination) {
            return nil
        }
        // A temporary/hidden file renamed over `document.ext.locked` is the
        // write-then-swap ransomware shape. Preserve the ordinary atomic-save
        // exemption for `.tmp -> final.cmake`, but count an extension appended
        // to an already named destination.
        let appendsToExistingExtension = !destinationStemExtension.isEmpty
        guard !destinationExtension.isEmpty,
              destinationExtension != sourceExtension,
              destinationExtension.count <= 16,
              (!sourceName.hasPrefix(".") || appendsToExistingExtension),
              (!temporaryExtensions.contains(sourceExtension) || appendsToExistingExtension),
              !sourceName.contains(".sb-"), !destinationName.contains(".sb-"),
              !routineDestinationExtensions.contains(destinationExtension)
        else { return nil }
        return destinationExtension
    }

    private static let temporaryExtensions: Set<String> = [
        "tmp", "temp", "download", "crdownload", "part", "partial", "opdownload",
        "swp", "swx", "lock", "new", "writing", "inprogress", "processing",
    ]

    /// Formats applications routinely produce by renaming. Ransomware never
    /// "encrypts" into these.
    private static let routineDestinationExtensions: Set<String> = [
        "json", "plist", "xml", "db", "sqlite", "sqlite3", "wal", "shm", "log", "txt",
        "md", "csv", "html", "css", "js", "ts", "swift", "h", "m", "c", "cpp", "o",
        "make", "map", "tmp", "temp", "processing", "cmake",
        "png", "jpg", "jpeg", "heic", "gif", "webp", "mov", "mp4", "m4a", "mp3", "wav",
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pages", "numbers", "key",
        "zip", "gz", "tar", "dmg", "pkg", "app", "bak", "old", "orig", "backup",
    ]
}

/// A filename copied into a backup is not a deployed canary. This policy is
/// intentionally limited to rename sources; existing write checks are unchanged.
enum CanaryRenamePolicy {
    /// Resolve aliases once during canary setup, never on the ES callback.
    static func directoryAliases(for directories: [URL]) -> Set<String> {
        Set(directories.flatMap { directory in
            [ESCallbackPath.normalize(directory.path),
             ESCallbackPath.normalize(directory.resolvingSymlinksInPath().path)]
        })
    }

    static func isProtectedSource(
        path: String,
        registeredPaths: Set<String>,
        protectedDirectories: Set<String>,
        matchesManagedName: (String) -> Bool
    ) -> Bool {
        guard path.hasPrefix("/") else { return false }
        let normalized = ESCallbackPath.normalize(path)
        if registeredPaths.contains(path) || registeredPaths.contains(normalized) { return true }
        // Preserve detection before deployment has adopted an earlier session's
        // canaries, but only in the actual protected home directories.
        guard protectedDirectories.contains((normalized as NSString).deletingLastPathComponent) else {
            return false
        }
        return matchesManagedName(ESCallbackPath.basename(normalized))
    }
}
