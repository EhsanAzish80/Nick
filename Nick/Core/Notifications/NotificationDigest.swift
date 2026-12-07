import Foundation
import UserNotifications

/// Delivery-only, bounded state. Counts are changes observed inside this window,
/// not the incident's lifetime count. Persisted incident evidence is never edited.
struct NotificationDigest {
    static let maximumIncidents = 100
    let windowID: String
    let deadline: Date
    private(set) var count: Int
    private(set) var occurrences: [String: Int]
    private(set) var hasExactCount: Bool

    init(now: Date) {
        windowID = UUID().uuidString
        deadline = now.addingTimeInterval(600)
        count = 0
        occurrences = [:]
        hasExactCount = true
    }

    init?(content: UNNotificationContent) {
        let info = content.userInfo
        guard let window = info["nickDigestWindow"] as? String,
              let end = info["nickDigestDeadline"] as? Double, end.isFinite,
              let count = info["nickDigestCount"] as? Int, count > 0,
              let counts = info["nickDigestOccurrences"] as? [String: Int],
              counts.count <= Self.maximumIncidents, counts.values.allSatisfy({ $0 > 0 }) else { return nil }
        windowID = window
        deadline = Date(timeIntervalSince1970: end)
        self.count = count
        occurrences = counts
        hasExactCount = info["nickDigestExact"] as? Bool ?? false
    }

    @discardableResult
    mutating func record(_ alert: ThreatAlert, allowNewIncident: Bool) -> Bool {
        let id = alert.id.uuidString
        if let previous = occurrences[id] {
            guard alert.occurrenceCount > previous else { return false }
            let delta = alert.occurrenceCount - previous
            let sum = count.addingReportingOverflow(delta)
            count = sum.overflow ? count : sum.partialValue
            hasExactCount = hasExactCount && !sum.overflow
            occurrences[id] = alert.occurrenceCount
        } else {
            guard allowNewIncident else { return false }
            guard occurrences.count < Self.maximumIncidents else {
                hasExactCount = false
                return true
            }
            occurrences[id] = alert.occurrenceCount
            count += 1
        }
        return true
    }

    func apply(to content: UNMutableNotificationContent, singleBody: String) {
        content.body = !hasExactCount ? "Updates from this app"
            : count == 1 ? singleBody : "\(count) updates from this app"
        content.userInfo["nickDigestWindow"] = windowID
        content.userInfo["nickDigestDeadline"] = deadline.timeIntervalSince1970
        content.userInfo["nickDigestCount"] = count
        content.userInfo["nickDigestOccurrences"] = occurrences
        content.userInfo["nickDigestExact"] = hasExactCount
    }
}
