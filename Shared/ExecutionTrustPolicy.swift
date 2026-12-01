// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Darwin
import Foundation

/// Decides when an executable's code signature is strong enough to skip a
/// content scan, and which locations are always worth scanning.
///
/// `CS_VALID` alone is not trust: every arm64 binary is at least ad-hoc signed,
/// and ad-hoc signatures carry no identity. Only platform binaries and
/// platform-binary status establishes who produced the code at this boundary.
/// A Team ID copied from the executable is only a claim until Security.framework
/// validates its certificate chain and revocation state.
enum ExecutionTrustPolicy {

    private static let launchAgentMarker = decode(
        "L0xpYnJhcnkvTGF1bmNoQWdlbnRzLw=="
    )

    private static func decode(_ base64: String) -> String {
        guard let data = Data(base64Encoded: base64),
              let value = String(data: data, encoding: .utf8)
        else { preconditionFailure("Invalid encoded policy literal") }
        return value
    }

    // <kern/cs_blobs.h>
    static let csValid: UInt32 = 0x0000_0001
    static let csAdhoc: UInt32 = 0x0000_0002
    static let csPlatformBinary: UInt32 = 0x0400_0000

    /// Identity-bearing signature as reported by Endpoint Security for a
    /// process image (`codesigning_flags`, `is_platform_binary`, `team_id`).
    static func hasTrustedSigner(codesigningFlags flags: UInt32, isPlatformBinary: Bool, teamID: String?) -> Bool {
        guard flags & csValid != 0, flags & csAdhoc == 0 else { return false }
        _ = teamID // never trust a self-asserted Team ID at the ES fast path
        return isPlatformBinary || flags & csPlatformBinary != 0
    }

    /// Read-only subtrees suitable for kernel read-target prefix mutes. Broader
    /// parents such as /System/Library and /usr/libexec contain writable firmlinks.
    static let sealedReadTargetPrefixes = [
        "/System/Applications/", "/System/Library/Frameworks/",
        "/System/Library/PrivateFrameworks/", "/System/Library/CoreServices/Finder.app/",
        "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/bin/", "/sbin/",
    ]

    /// Evaluated once at ES client startup. An unsealed system or a subtree
    /// on another device keeps the default event subscriptions.
    static func mountedSealedReadPrefixes() -> [String] {
        var attributes = attrlist()
        attributes.bitmapcount = UInt16(ATTR_BIT_MAP_COUNT)
        attributes.volattr = ATTR_VOL_INFO | UInt32(ATTR_VOL_CAPABILITIES)
        struct VolumeAttributes {
            var length: UInt32 = 0
            var volume = vol_capabilities_attr_t()
        }
        var result = VolumeAttributes()
        var root = stat()
        let size = MemoryLayout<VolumeAttributes>.size
        let sealed = UInt32(VOL_CAP_FMT_SEALED)
        guard stat("/", &root) == 0,
              getattrlist("/", &attributes, &result, size, 0) == 0,
              result.length == size,
              result.volume.valid.0 & result.volume.capabilities.0 & sealed != 0 else { return [] }
        // A firmlink can map a descendant of an otherwise sealed directory
        // onto Data. Prefix mutes cannot express exceptions below that point.
        guard let firmlinks = try? String(contentsOfFile: "/usr/share/firmlinks", encoding: .utf8) else { return [] }
        let sources = firmlinks.split(separator: "\n").compactMap { $0.split(separator: "\t").first }
        return sealedReadTargetPrefixes.filter { prefix in
            var directory = stat()
            return stat(prefix, &directory) == 0 && directory.st_dev == root.st_dev
                && !sources.contains { $0.hasPrefix(prefix) }
        }
    }

    /// A candidate for a cheaper signature check, never proof of signing identity.
    static func isSealedSystemPath(_ path: String) -> Bool {
        guard !path.contains("/../"), !path.hasSuffix("/..") else { return false }
        if path.hasPrefix("/usr/libexec/") {
            let name = path.dropFirst("/usr/libexec/".count)
            return !name.isEmpty && !name.contains("/")
        }
        return sealedReadTargetPrefixes.contains { path.hasPrefix($0) }
    }

    /// Locations malware uses for staging and persistence. Code executed from
    /// here is scanned even when it carries a Developer ID signature, because
    /// signed-then-revoked droppers routinely run from these paths.
    static func isHighRiskLocation(_ path: String) -> Bool {
        if path.hasPrefix("/System/Volumes/") { return true }
        if isSealedSystemPath(path) { return false }

        let prefixes = [
            "/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
            "/var/folders/", "/private/var/folders/",
            "/Users/Shared/", "/Volumes/",
            launchAgentMarker, "/Library/LaunchDaemons/",
            "/Library/PrivilegedHelperTools/", "/Library/Application Support/",
            "/Library/Scripts/",
        ]
        if prefixes.contains(where: { path.hasPrefix($0) }) { return true }

        if path.hasPrefix("/Users/") {
            let markers = [
                "/Downloads/", "/Desktop/", launchAgentMarker,
                "/Library/Application Support/", "/Library/Application Scripts/",
                "/Library/Scripts/", "/Library/Caches/", "/.local/", "/.config/",
            ]
            if markers.contains(where: { path.contains($0) }) { return true }
        }

        return hasHiddenComponent(path)
    }

    /// Whether AUTH_EXEC should content-scan the image (after responding).
    static func shouldScanOnExec(path: String, hasTrustedSigner: Bool) -> Bool {
        !hasTrustedSigner || isHighRiskLocation(path)
    }

    /// Select only the interpreter's script operand, never data arguments after
    /// a script or inline program. argv includes argv[0], as supplied by ES.
    static func scriptOperand(executablePath: String, arguments: [String]) -> String? {
        let name = URL(fileURLWithPath: executablePath).lastPathComponent.lowercased()
        let shells: Set<String> = ["sh", "bash", "zsh", "ksh", "fish"]
        let runtimes: Set<String> = ["python", "python3", "node", "perl", "ruby", "osascript"]
        guard shells.contains(name) || runtimes.contains(name), arguments.count > 1 else { return nil }
        var index = 1
        while index < arguments.count {
            let argument = arguments[index]
            if argument == "--" {
                index += 1
                break
            }
            if argument == "-" { return nil } // stdin, following operands are data
            if !argument.hasPrefix("-") { break }
            if shells.contains(name) {
                // Inline command and stdin modes have no script-file operand.
                if argument.dropFirst().contains("c") || argument.dropFirst().contains("s") { return nil }
                guard ["-e", "-u", "-x", "-v", "-f", "-n", "-l", "-ex", "-eu", "-eux"].contains(argument) else { return nil }
            } else {
                if ["-c", "-m", "-e", "--eval", "-p", "--print"].contains(argument) { return nil }
                // Unknown/runtime options may consume operands; don't guess.
                guard ["-B", "-E", "-I", "-s", "-S", "-u", "-O", "-OO"].contains(argument),
                      name == "python" || name == "python3" else { return nil }
            }
            index += 1
        }
        guard index < arguments.count, arguments[index].hasPrefix("/") else { return nil }
        return URL(fileURLWithPath: arguments[index]).standardizedFileURL.path
    }

    /// Returns the review severity for execution provenance that macOS marked
    /// as quarantined but that has no validated Developer ID or platform
    /// identity. A downloader/interpreter parent raises urgency; it never
    /// changes the finding into an automatic block.
    static func quarantinedExecutionSeverity(
        hasTrustedSigner: Bool,
        hasQuarantineOrigin: Bool,
        parentIsInterpreter: Bool,
        parentHasNetworkSocket: Bool
    ) -> String? {
        guard !hasTrustedSigner, hasQuarantineOrigin else { return nil }
        return parentIsInterpreter || parentHasNetworkSocket ? "high" : "medium"
    }

    /// A dot-prefixed directory or file anywhere below the root. Hidden
    /// staging directories are a hallmark of macOS stealers and loaders.
    static func hasHiddenComponent(_ path: String) -> Bool {
        path.split(separator: "/").contains { component in
            component.hasPrefix(".") && component != "." && component != ".."
        }
    }
}
