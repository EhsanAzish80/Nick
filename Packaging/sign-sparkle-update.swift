import Foundation
import Security
import CryptoKit

enum SparkleSigningError: Error, CustomStringConvertible {
    case invalidInput, keyUnavailable(OSStatus), signerFailed, invalidSignature, packageChanged
    var description: String {
        switch self {
        case .invalidInput: return "Invalid signing arguments, package, or embedded public key."
        case .keyUnavailable(let status): return "Existing Sparkle Keychain item unavailable (status \(status)); no key was generated."
        case .signerFailed: return "Sparkle signing failed; private key material was not logged."
        case .invalidSignature: return "Signature does not match the app's embedded Sparkle public key."
        case .packageChanged: return "Package changed during signing; refusing signature receipt."
        }
    }
}

struct SparkleSigningReceipt: Encodable {
    let packageSHA256: String
    let signature: String
    let length: Int
    let signatureVerified = true
    let privateKeySaved = false
}

enum SparklePackageSigning {
    static func digest(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    // Dependencies are injected only by compiled local tests. Production uses
    // Security.framework and the bundled Sparkle tool below, with no fallback.
    static func sign(package: URL, publicKey: Data,
                     keyProvider: () throws -> Data,
                     signer: (Data) throws -> Data) throws -> SparkleSigningReceipt {
        guard publicKey.count == 32,
              (try? package.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
              let bytes = try? Data(contentsOf: package) else { throw SparkleSigningError.invalidInput }
        let before = digest(bytes)
        var secret = try keyProvider()
        defer { secret.resetBytes(in: 0..<secret.count) }
        guard !secret.isEmpty else { throw SparkleSigningError.signerFailed }
        let signature = try signer(secret)
        guard signature.count == 64,
              let key = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey),
              key.isValidSignature(signature, for: bytes) else { throw SparkleSigningError.invalidSignature }
        guard let after = try? Data(contentsOf: package), digest(after) == before else {
            throw SparkleSigningError.packageChanged
        }
        return SparkleSigningReceipt(packageSHA256: before,
                                     signature: signature.base64EncodedString(), length: bytes.count)
    }

    static func existingKey(account: String) throws -> Data {
        var value: CFTypeRef?
        let status = SecItemCopyMatching([
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "https://sparkle-project.org",
            kSecAttrAccount as String: account,
            kSecReturnData as String: true
        ] as CFDictionary, &value)
        guard status == errSecSuccess, let key = value as? Data else {
            throw SparkleSigningError.keyUnavailable(status)
        }
        return key
    }

    static func runSigner(tool: URL, package: URL, secret: Data) throws -> Data {
        let process = Process()
        process.executableURL = tool
        // Feed the existing key through stdin. Never let sign_update open the
        // login Keychain itself, and never export a key file or command argument.
        process.arguments = ["--ed-key-file", "-", "-p", package.path]
        let input = Pipe(), output = Pipe()
        process.standardInput = input
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        do { try process.run() } catch { throw SparkleSigningError.signerFailed }
        do { try input.fileHandleForWriting.write(contentsOf: secret) }
        catch {
            try? input.fileHandleForWriting.close()
            process.terminate()
            process.waitUntilExit()
            throw SparkleSigningError.signerFailed
        }
        try? input.fileHandleForWriting.close()
        let data = output.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0,
              let text = String(data: data, encoding: .utf8),
              let signature = Data(base64Encoded: text.trimmingCharacters(in: .whitespacesAndNewlines)) else {
            throw SparkleSigningError.signerFailed
        }
        return signature
    }
}

#if !SPARKLE_SIGNING_TESTS
struct SparkleSigningCommand {
    static func main() {
        do {
            let args = Array(CommandLine.arguments.dropFirst())
            let allowed: Set<String> = ["--package", "--app", "--sign-update", "--account", "--output"]
            guard args.count == allowed.count * 2 else { throw SparkleSigningError.invalidInput }
            var options: [String: String] = [:]
            for index in stride(from: 0, to: args.count, by: 2) {
                guard allowed.contains(args[index]), options[args[index]] == nil, !args[index + 1].isEmpty else {
                    throw SparkleSigningError.invalidInput
                }
                options[args[index]] = args[index + 1]
            }
            let package = URL(fileURLWithPath: options["--package"]!)
            let receiptURL = URL(fileURLWithPath: options["--output"]!)
            guard receiptURL.resolvingSymlinksInPath().standardizedFileURL != package.resolvingSymlinksInPath().standardizedFileURL,
                  !FileManager.default.fileExists(atPath: receiptURL.path) else { throw SparkleSigningError.invalidInput }
            let tool = URL(fileURLWithPath: options["--sign-update"]!)
            let info = URL(fileURLWithPath: options["--app"]!).appendingPathComponent("Contents/Info.plist")
            guard FileManager.default.isExecutableFile(atPath: tool.path),
                  let data = try? Data(contentsOf: info),
                  let plist = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
                  let encoded = plist["SUPublicEDKey"] as? String,
                  let publicKey = Data(base64Encoded: encoded) else { throw SparkleSigningError.invalidInput }
            let receipt = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
                keyProvider: { try SparklePackageSigning.existingKey(account: options["--account"]!) },
                signer: { try SparklePackageSigning.runSigner(tool: tool, package: package, secret: $0) })
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            try encoder.encode(receipt).write(to: receiptURL, options: .atomic)
            print("sparkle:edSignature=\"\(receipt.signature)\" length=\"\(receipt.length)\"")
        } catch {
            // Deliberately omit subprocess output and key contents from diagnostics.
            let message = (error as? SparkleSigningError)?.description ?? "Sparkle signing failed; no receipt was accepted."
            FileHandle.standardError.write(Data((message + "\n").utf8))
            exit(1)
        }
    }
}
SparkleSigningCommand.main()
#endif
