// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import SwiftUI

struct ProcessTerminationButton: View {
    let target: ManualProcessTarget
    let escalate: Bool
    @State private var confirming = false
    @State private var requesting = false
    @State private var result: ManualProcessTarget.Result?

    var body: some View {
        if let result {
            Text(message(for: result))
                .font(.nickBodyMedium)
        } else if confirming || requesting || RansomwareTerminationPolicy.maySignalKill(
            expected: target.instance, current: .capture(pid: target.instance.pid)
        ) {
            Button {
                confirming = true
            } label: {
                Label(requesting ? "Requesting…" : "Terminate Process", systemImage: "xmark.circle")
                    .font(.nickButton)
            }
            .buttonStyle(.nickDestructive)
            .disabled(requesting)
            .confirmationDialog("Terminate \(target.name)?", isPresented: $confirming, titleVisibility: .visible) {
                Button("Terminate Process", role: .destructive) {
                    requesting = true
                    Task { @MainActor in
                        result = await target.request(escalate: escalate)
                        requesting = false
                    }
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text(escalate ? "Nick will ask this process to quit, then force it to stop if it is still running. Unsaved work may be lost."
                              : "Nick will ask this process to quit. Unsaved work may be lost.")
            }
        }
    }

    private func message(for result: ManualProcessTarget.Result) -> String {
        switch result {
        case .requested: return "Termination requested."
        case .unavailable: return "The original process could not be verified."
        case .denied: return "macOS declined the termination request."
        }
    }
}
