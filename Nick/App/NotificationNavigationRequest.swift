import Foundation
import Observation

/// One in-memory user navigation intent. It survives delayed scene construction
/// without creating SecurityEngine or touching persisted incident state.
@MainActor
@Observable
final class NotificationNavigationRequest {
    private(set) var alertID: UUID?

    func request(_ alertID: UUID?) { self.alertID = alertID }

    func take() -> UUID? {
        defer { alertID = nil }
        return alertID
    }
}
