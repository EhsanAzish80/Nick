// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import Foundation

// MARK: - NickHelperProtocol

/// XPC protocol exposed by the privileged helper to the main app.
///
/// Every method is strictly read-only. No write, move, create, or delete
/// operations are ever exposed through this interface. All path-based methods
/// validate their inputs against `HelperPathAllowlist` before touching the
/// filesystem.
///
/// - Note: SECURITY: This is the full attack surface of the privileged helper.
///   Any change to this protocol must be reviewed for privilege escalation risk.
@objc protocol NickHelperProtocol {

    /// Returns the SIP (System Integrity Protection) status.
    func getSIPStatus(reply: @escaping (Bool) -> Void)

    /// Returns the Application Firewall enabled state.
    func getFirewallStatus(reply: @escaping (Bool) -> Void)

    /// Reads a plist at a privileged path that has been approved by `HelperPathAllowlist`.
    ///
    /// - Parameters:
    ///   - path: Absolute path to the plist file. Must satisfy `HelperPathAllowlist.validate(_:)`.
    ///   - reply: Called with the raw plist data, or `nil` and a generic error on failure.
    func readProtectedPlist(atPath path: String, reply: @escaping (Data?, Error?) -> Void)

    /// Returns a list of listening ports with associated process names.
    func getListeningPorts(reply: @escaping ([String: [NSNumber]]) -> Void)
}

// MARK: - HelperPathAllowlist

/// Validates file paths before the helper attempts to read them.
///
/// The allowlist is the sole gate between an arbitrary caller-supplied path and
/// a privileged file-system read. It must be exhaustive and minimal: every
/// directory the helper legitimately needs is listed, and nothing else.
///
/// Validation steps (applied in order):
/// 1. Reject null bytes — filesystem APIs stop at the first null, creating a mismatch.
/// 2. Reject paths longer than 4 096 bytes — prevents stack-allocation attacks.
/// 3. Reject relative paths — the helper only reads from known absolute locations.
/// 4. Reject percent-encoded path separators (`%2F`, `%2f`) — URL-decode bypass.
/// 5. Normalise unicode to NFC — prevents look-alike character bypass.
/// 6. Resolve symlinks — prevents symlinks that escape an allowed directory.
/// 7. Confirm the resolved path starts with an allowed prefix.
///
/// - Note: SECURITY: Adding a prefix to `allowedPrefixes` expands the helper's
///   read surface. Review every addition against the principle of least privilege.
enum HelperPathAllowlist {

    /// Directories the helper is permitted to read plist files from.
    /// Each entry must end with `/` to prevent prefix-bypass (e.g. `/Library/LaunchDaemonsEvil`).
    static let allowedPrefixes: [String] = [
        "/Library/LaunchDaemons/",
        "/Library/LaunchAgents/",
        "/Library/Preferences/",
        "/System/Library/LaunchDaemons/",
        "/System/Library/LaunchAgents/",
    ]

    /// Maximum accepted byte length for a path string.
    static let maxPathLength = 4_096

    /// Returns `true` if `path` passes all validation checks.
    ///
    /// - Parameter path: The caller-supplied path string.
    /// - Returns: `true` only when the path resolves to an allowed directory.
    static func validate(_ path: String) -> Bool {
        // 1. Reject null bytes.
        // SECURITY: A null byte terminates C strings; a path "a\0../etc/passwd"
        // looks valid to String but truncates at the null in C file APIs.
        guard !path.contains("\0") else { return false }

        // 2. Reject oversized paths.
        guard path.utf8.count <= maxPathLength else { return false }

        // 3. Require an absolute path.
        guard path.hasPrefix("/") else { return false }

        // 4. Reject percent-encoded separators.
        // SECURITY: "%2F" and "%2f" represent '/' in URL encoding. A caller could
        // use them to confuse a naive prefix check before URL decoding is applied.
        let lower = path.lowercased()
        guard !lower.contains("%2f") else { return false }

        // 5. Reject any path containing a '..' traversal component.
        // SECURITY: /Library/LaunchDaemons/../../etc/passwd resolves to /etc/passwd.
        // Reject '..' in the raw input so traversal attacks never reach step 6.
        let rawComponents = path.components(separatedBy: "/")
        guard !rawComponents.contains("..") else { return false }

        // 6. Normalise unicode to NFC.
        // SECURITY: Two visually identical strings can differ in byte representation
        // (composed vs. decomposed form). Normalise before comparing.
        let normalised = path.precomposedStringWithCanonicalMapping

        // 7. Resolve symlinks.
        // SECURITY: A symlink inside /Library/LaunchDaemons/ could point to /etc/passwd.
        // Resolving symlinks before the prefix check prevents this.
        let resolved = URL(fileURLWithPath: normalised).resolvingSymlinksInPath().path

        // 8. Check against the allowlist.
        return allowedPrefixes.contains { resolved.hasPrefix($0) }
    }
}

// MARK: - Mach Service Name

/// Mach service name used to register/look up the helper.
let NickHelperMachServiceName = "com.ehsanazish.nick.helper"
