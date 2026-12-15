// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import SwiftUI

struct IntegrityReviewGroup: Identifiable {
    struct Key: Hashable { let path: String; let change: String }
    let id: Key
    let violations: [IntegrityViolation]
    var latest: IntegrityViolation { violations[0] }
    static func group(_ violations: [IntegrityViolation]) -> [Self] {
        Dictionary(grouping: violations) { Key(path: $0.path, change: $0.violationType.rawValue) }
            .map { Self(id: $0.key, violations: $0.value.sorted { $0.timestamp > $1.timestamp }) }
            .sorted { left, right in
                if left.latest.timestamp != right.latest.timestamp { return left.latest.timestamp > right.latest.timestamp }
                if left.id.path != right.id.path { return left.id.path < right.id.path }
                return left.id.change < right.id.change
            }
    }
}

struct IntegrityView: View {
    @Environment(ExtensionXPCClient.self) private var xpcClient
    @State private var selected: Set<UUID> = []
    @State private var preview: FIMReviewPreview?
    @State private var working = false
    @State private var message: String?

    private var groups: [IntegrityReviewGroup] { IntegrityReviewGroup.group(xpcClient.integrityViolations) }
    private var selectedRecords: [IntegrityViolation] { xpcClient.integrityViolations.filter { selected.contains($0.id) } }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                HStack(alignment: .top, spacing: 16) {
                    Image(systemName: "doc.badge.clock")
                        .font(.system(size: 28)).foregroundStyle(Color.nickAccent)
                        .frame(width: 64, height: 64)
                        .background(Color.nickAccent.opacity(0.10), in: RoundedRectangle(cornerRadius: 16))
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Know what changed").font(.title2.bold())
                        Text("Nick keeps a record when important files are added, changed or removed. An app update or a change you made can explain an entry. A file change alone does not mean malware.")
                            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 0)
                }
                HStack(alignment: .top, spacing: 16) {
                    guide("How to review", icon: "list.bullet.clipboard", text: "Start with the file path and the date. Check whether you installed an app or changed a setting then. Select only changes you recognize. Leave unfamiliar startup items, shell settings or scheduled jobs pending while you investigate.")
                    guide("What acknowledgment means", icon: "checkmark.seal", text: "You confirm that you reviewed the selected changes and accept the current state shown in the next step. Nick keeps the original evidence, updates the reference for those files and continues watching for future changes. It does not delete a file or declare it malware-free.")
                }
                VStack(alignment: .leading, spacing: 14) {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("Changes to review").font(.headline)
                            Text("Groups: \(groups.count) · Recorded changes: \(xpcClient.integrityViolations.count)")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Review selected (\(selectedRecords.count))") { prepare(selectedRecords) }
                            .buttonStyle(.borderedProminent)
                            .disabled(working || selectedRecords.isEmpty)
                    }
                    if let message {
                        Label(message, systemImage: "info.circle")
                            .font(.subheadline).foregroundStyle(.secondary).textSelection(.enabled)
                    }
                    if groups.isEmpty {
                        ContentUnavailableView("Nothing waiting for review", systemImage: "checkmark.shield",
                            description: Text("Nick will show future changes here. File monitoring remains active."))
                    } else {
                        VStack(spacing: 0) {
                            ForEach(groups) { group in
                                changeRow(group)
                                if group.id != groups.last?.id { Divider().padding(.leading, 50) }
                            }
                        }
                        .background(.background, in: RoundedRectangle(cornerRadius: 14))
                        .overlay(RoundedRectangle(cornerRadius: 14).stroke(.quaternary, lineWidth: 1))
                    }
                }
                Label("Already restored or removed? You can still review the earlier change. The next step shows what exists now before anything is acknowledged.", systemImage: "clock.arrow.circlepath")
                    .font(.subheadline).foregroundStyle(.secondary)
                DisclosureGroup("About the file reference") {
                    Text("The reference, also called a baseline, is the recorded state Nick compares against. Acknowledgment updates only the files in your review. There is no need to rebuild the whole baseline to clear old entries. Unselected changes stay pending.")
                        .font(.subheadline).foregroundStyle(.secondary).padding(.top, 8)
                }
            }
            .padding(28).frame(maxWidth: 1100, alignment: .leading).frame(maxWidth: .infinity)
        }
        .background(Color.backgroundPrimary)
        .navigationTitle("File Integrity")
        .sheet(item: $preview) { review in reviewSheet(review) }
    }

    private func guide(_ title: String, icon: String, text: String) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(title, systemImage: icon).font(.headline)
            Text(text).font(.subheadline).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity, alignment: .leading).padding(18)
        .background(Color.backgroundSecondary, in: RoundedRectangle(cornerRadius: 14))
    }

    private func changeRow(_ group: IntegrityReviewGroup) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Toggle("Select changes for \(group.latest.path)", isOn: Binding(
                get: { group.violations.allSatisfy { selected.contains($0.id) } },
                set: { value in
                    for record in group.violations {
                        if value { selected.insert(record.id) } else { selected.remove(record.id) }
                    }
                }))
                .toggleStyle(.checkbox).labelsHidden().padding(.top, 3)
            VStack(alignment: .leading, spacing: 7) {
                Text(group.latest.path).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                HStack(spacing: 10) {
                    Text(group.latest.violationType.rawValue.capitalized).fontWeight(.medium)
                    Text("\(group.violations.count) recorded \(group.violations.count == 1 ? "change" : "changes")")
                    Text(group.latest.timestamp.formatted(date: .abbreviated, time: .shortened))
                }
                .font(.caption).foregroundStyle(.secondary)
            }.frame(maxWidth: .infinity, alignment: .leading)
            Button("Review…") { prepare(group.violations) }.disabled(working)
        }
        .padding(16).disabled(working)
    }

    private func prepare(_ records: [IntegrityViolation]) {
        working = true
        message = nil
        xpcClient.prepareFIMReview(ids: records.map(\.id)) { result in
            working = false
            if let result { preview = result }
            else { message = "Nick couldn’t prepare this review. A file may be unreadable or the pending records may have changed. Nothing was acknowledged. Check protection and review the latest entries." }
        }
    }

    private func reviewSheet(_ review: FIMReviewPreview) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Review before acknowledging").font(.title2.bold())
            Text("Recorded changes: \(review.violations.count) · Files: \(review.states.count). Accept only the current states below that you recognize.")
                .foregroundStyle(.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    ForEach(review.states, id: \.path) { state in
                        VStack(alignment: .leading, spacing: 8) {
                            Text(state.path).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                            Label(state.sha256 == nil ? "Currently absent" : "Currently present", systemImage: state.sha256 == nil ? "doc.badge.minus" : "doc")
                                .font(.subheadline.bold())
                            let records = review.violations.filter { $0.path == state.path }
                            ForEach(records) { record in
                                Text("\(record.violationType.rawValue.capitalized) · \(record.timestamp.formatted(date: .abbreviated, time: .shortened))")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            DisclosureGroup("Technical evidence") {
                                VStack(alignment: .leading, spacing: 8) {
                                    Text("Current SHA-256: \(state.sha256 ?? "File absent")")
                                    ForEach(records) { record in
                                        Text("Record \(record.id.uuidString)\nPrevious reference: \(record.expectedHash ?? "No previous file")\nAt detection: \(record.actualHash ?? "File absent")")
                                    }
                                }
                                .font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary).textSelection(.enabled)
                                .padding(.top, 6)
                            }

                        }
                        Divider()
                    }
                }
            }
            Text("Acknowledging keeps the original evidence and accepts only these current file states as the reference. Other findings stay pending. If a file changes again or this review expires, Nick will ask you to review it again.")
                .font(.subheadline).foregroundStyle(.secondary)
            HStack {
                Button("Cancel", role: .cancel) { preview = nil }.disabled(working)
                Spacer()
                if working { ProgressView().controlSize(.small) }
                Button("Acknowledge reviewed changes") {
                    working = true
                    xpcClient.acknowledgeFIMReview(review) { accepted in
                        working = false
                        preview = nil
                        if accepted {
                            selected.subtract(review.violations.map(\.id))
                            message = "Acknowledged \(review.violations.count) changes. Original evidence was kept; monitoring continues."
                        } else {
                            message = "Review was not applied. Authorization may have been cancelled, a file changed, or the review expired. Prepare a new review; pending records remain."
                        }
                    }
                }
                .buttonStyle(.borderedProminent).disabled(working)
            }
        }
        .padding(24).frame(width: 720, height: 620)
        .interactiveDismissDisabled(working)
    }
}
