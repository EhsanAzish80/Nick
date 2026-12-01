// Use the extension's FileScanner, ScanCache and SignatureDatabase directly in
// the test target. Their shared dependencies come from the app test host.
@testable import Nick

typealias ScanCandidatePolicy = Nick.ScanCandidatePolicy
typealias ScanWorkDiagnostics = Nick.ScanWorkDiagnostics
typealias StrictBlockingPolicy = Nick.StrictBlockingPolicy
typealias OpenedScanFile = Nick.OpenedScanFile
typealias StreamingFileHasher = Nick.StreamingFileHasher
typealias OneTimeFileAllowance = Nick.OneTimeFileAllowance
typealias ReviewedFileAllowancePolicy = Nick.ReviewedFileAllowancePolicy
typealias YARAEngine = Nick.YARAEngine
typealias YARAMatch = Nick.YARAMatch
typealias YARAError = Nick.YARAError
typealias YARAVerdictPolicy = Nick.YARAVerdictPolicy
typealias BundledHashCatalog = Nick.BundledHashCatalog
typealias ThreatIntelligenceCanary = Nick.ThreatIntelligenceCanary
typealias SignedThreatIntelligenceBundleStore = Nick.SignedThreatIntelligenceBundleStore
typealias ThreatIntelligenceBundleTrustAnchor = Nick.ThreatIntelligenceBundleTrustAnchor
