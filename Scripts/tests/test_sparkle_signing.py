import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'Packaging/sign-sparkle-update.swift'

HARNESS = r'''
import Foundation
import CryptoKit
struct SigningTests {
 static func main() throws {
  let root = URL(fileURLWithPath: CommandLine.arguments[1])
  let package = root.appendingPathComponent("fixture.pkg")
  let bytes = Data("harmless signing fixture".utf8)
  try bytes.write(to: package)
  let key = Curve25519.Signing.PrivateKey()
  let signature = try key.signature(for: bytes)
  let publicKey = key.publicKey.rawRepresentation
  let provider = { key.rawRepresentation }
  let good = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
      keyProvider: provider, signer: { _ in signature })
  precondition(good.signatureVerified && !good.privateKeySaved && good.length == bytes.count)
  precondition(good.packageSHA256 == SparklePackageSigning.digest(bytes))
  func fails(_ expected: String, _ action: () throws -> Void) {
   do { try action(); fatalError("Expected rejection: \(expected)") }
   catch let error as SparkleSigningError {
    switch (expected, error) {
    case ("key", .keyUnavailable), ("signer", .signerFailed),
         ("signature", .invalidSignature), ("changed", .packageChanged), ("input", .invalidInput): break
    default: fatalError("Unexpected rejection")
    }
   } catch { fatalError("Unexpected error") }
  }
  fails("signature") {
   _ = try SparklePackageSigning.sign(package: package,
       publicKey: Curve25519.Signing.PrivateKey().publicKey.rawRepresentation,
       keyProvider: provider, signer: { _ in signature })
  }
  fails("signature") {
   _ = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
       keyProvider: provider, signer: { _ in Data([1, 2, 3]) })
  }
  fails("key") {
   _ = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
       keyProvider: { throw SparkleSigningError.keyUnavailable(-25300) },
       signer: { _ in fatalError("Signer must not run after key failure") })
  }
  fails("signer") {
   _ = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
       keyProvider: provider, signer: { _ in throw SparkleSigningError.signerFailed })
  }
  fails("input") {
   _ = try SparklePackageSigning.sign(package: package, publicKey: Data(),
       keyProvider: { fatalError("Key must not be requested for invalid input") }, signer: { _ in signature })
  }
  fails("input") {
   _ = try SparklePackageSigning.sign(package: root.appendingPathComponent("missing"), publicKey: publicKey,
       keyProvider: { fatalError("Key must not be requested for missing package") }, signer: { _ in signature })
  }
  fails("changed") {
   _ = try SparklePackageSigning.sign(package: package, publicKey: publicKey,
       keyProvider: provider, signer: { _ in
        try Data("changed".utf8).write(to: package)
        return signature
       })
  }
  try bytes.write(to: package)
  let script = root.appendingPathComponent("fake-sign-update")
  let scriptText = """
  #!/bin/sh
  [ "$#" -eq 4 ] && [ "$1" = "--ed-key-file" ] && [ "$2" = "-" ] && [ "$3" = "-p" ] || exit 7
  exec /usr/bin/python3 -c 'import sys; assert sys.stdin.buffer.read() == b"synthetic-test-key"; print("\(signature.base64EncodedString())")'
  """
  try Data(scriptText.utf8).write(to: script)
  try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: script.path)
  let returned = try SparklePackageSigning.runSigner(tool: script, package: package,
                                                   secret: Data("synthetic-test-key".utf8))
  precondition(returned == signature)
  fails("signer") {
   _ = try SparklePackageSigning.runSigner(tool: root.appendingPathComponent("missing-tool"), package: package, secret: Data())
  }
  print("10 signing contract cases passed; only ephemeral test keys used")
 }
}
try SigningTests.main()
'''

@unittest.skipUnless(os.uname().sysname == 'Darwin', 'Swift Security framework requires macOS')
class SparkleSigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sparkle-sign-tests-')
        cls.work = Path(cls.temp.name)
        cls.tool = cls.work / 'sign-sparkle-update'
        cls.harness = cls.work / 'contracts'
        harness = cls.work / 'Harness.swift'
        harness.write_text(SOURCE.read_text() + "\n" + HARNESS)
        common = ['xcrun', 'swiftc', '-module-cache-path', str(cls.work / 'ModuleCache')]
        subprocess.run(common + [str(SOURCE), '-o', str(cls.tool)], check=True, text=True)
        subprocess.run(common + ['-D', 'SPARKLE_SIGNING_TESTS', str(harness), '-o', str(cls.harness)], check=True, text=True)

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_signing_contracts_and_stdin_transport(self):
        result = subprocess.run([str(self.harness), str(self.work)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('10 signing contract cases passed', result.stdout)

    def test_cli_rejects_missing_arguments_without_receipt(self):
        result = subprocess.run([str(self.tool)], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertIn('Invalid signing arguments', result.stderr)

    def test_cli_never_overwrites_package_or_existing_receipt(self):
        package = self.work / 'preserved.pkg'
        package.write_bytes(b'original package')
        receipt = self.work / 'preserved-receipt.json'
        receipt.write_bytes(b'original receipt')
        for output in [package, receipt]:
            result = subprocess.run([str(self.tool), '--package', str(package),
                '--app', str(self.work), '--sign-update', '/usr/bin/true',
                '--account', 'unused-test-account', '--output', str(output)],
                capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Invalid signing arguments', result.stderr)
        self.assertEqual(package.read_bytes(), b'original package')
        self.assertEqual(receipt.read_bytes(), b'original receipt')

    def test_workflow_uses_helper_without_direct_account_lookup(self):
        workflow = (ROOT / 'Packaging/release.sh').read_text()
        self.assertNotRegex(workflow, r'(?m)^\s*"\$\{SPARKLE_BIN\}/sign_update"\s+--account')
        self.assertIn('"${SCRIPT_DIR}/sign-sparkle-update.swift"', workflow)
        self.assertIn('--output "${RELEASE_EVIDENCE}/sparkle-signature.json"', workflow)

if __name__ == '__main__':
    unittest.main()
