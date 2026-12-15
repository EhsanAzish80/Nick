// MARK: - Nick
// Copyright © 2026 Ehsan Azish — github.com/EhsanAzish80
// Licensed under AGPL-3.0. See LICENSE for details.

import AppKit
import SwiftUI
import UserNotifications

// MARK: - NickProcessInfo + Identifiable

extension NickProcessInfo: Identifiable {
    public var id: Int32 { pid }
}

// MARK: - System Preferences URLs
// Extracted as constants so they can be updated in one place if Apple changes the scheme.
private enum SystemPrefsURL {
    /// Opens the Notifications pane in System Settings.
    static let notifications = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings")!
}

/// Full application window opened from the menu bar "Open Nick" button.
///
/// Uses a `NavigationSplitView` sidebar so every monitoring domain — Overview,
/// Audit, Network, Processes, Persistence, Alerts, and Scanner — is reachable
/// from a persistent list on the left. The main SecurityEngine is injected via
/// the SwiftUI environment from `NickApp`.
///
/// Activation policy: `.regular` (Dock icon) while this window is visible;
/// `.accessory` (menu-bar-only) when it closes.
struct MainWindowView: View {

    @Environment(ExtensionXPCClient.self) private var xpcClient

    @Environment(SecurityEngine.self) private var engine
    @Environment(NotificationNavigationRequest.self) private var notificationNavigation
    @Environment(\.openWindow) private var openWindow
    @State private var selectedSection: SidebarSection? = .overview
    @State private var simpleSelection: SimpleSection? = .home
    @AppStorage("hasCompletedOnboarding") private var hasCompletedOnboarding = false
    @AppStorage("appAppearance") private var appAppearance: AppAppearance = .system
    @AppStorage(InterfaceMode.storageKey) private var interfaceMode: InterfaceMode = .simple
    @State private var notificationsDenied = false

    private var resolvedColorScheme: ColorScheme? {
        switch appAppearance {
        case .dark:   return .dark
        case .light:  return .light
        case .system: return nil
        }
    }

    // Badges represent unseen incidents. ProtectionStatus separately represents
    // findings that still need a review decision.
    private var activeAlertCount: Int {
        engine.unseenIncidentCount
    }

    var body: some View {
        if !hasCompletedOnboarding {
            WelcomeView(hasCompletedOnboarding: $hasCompletedOnboarding)
        } else {
            ProtectionSetupGate {
                VStack(spacing: 0) {
                    // Simple mode shows this as an inset row on Activity and Protection.
                    if notificationsDenied && interfaceMode == .advanced {
                        HStack(spacing: NickSpacing.sm) {
                            Image(systemName: "bell.slash")
                                .foregroundStyle(Color.statusYellow)
                            Text("Notifications are disabled. Nick can't alert you about threats.")
                                .font(.nickBodySmall)
                                .foregroundStyle(Color.textSecondary)
                            Spacer()
                            Button("Enable") {
                                NSWorkspace.shared.open(SystemPrefsURL.notifications)
                            }
                            .font(.nickCaption)
                            Button("Dismiss") {
                                notificationsDenied = false
                            }
                            .font(.nickCaption)
                            .foregroundStyle(Color.textTertiary)
                        }
                        .padding(NickSpacing.md)
                        .background(Color.statusYellow.opacity(0.12))
                    }
                    mainContent
                }
            }
            .task {
                WindowActivationDiagnostics.shared.record(.viewTaskBeforeActivation)
                // Switch to .regular before calling requestAuthorization — macOS
                // silently drops the dialog for .accessory-policy apps.
                NSApp.setActivationPolicy(.regular)
                NSApp.activate()
                WindowActivationDiagnostics.shared.record(.viewTaskAfterActivation)
                let settings = await UNUserNotificationCenter.current().notificationSettings()
                if settings.authorizationStatus == .denied {
                    notificationsDenied = true
                } else if settings.authorizationStatus == .notDetermined {
                    let granted = await NotificationManager.shared.requestPermission()
                    notificationsDenied = !granted
                }
            }
        }
    }

    @ViewBuilder
    private var mainContent: some View {
        NavigationSplitView {
            if interfaceMode == .simple {
                SimpleSidebar(selection: $simpleSelection, activityBadge: activeAlertCount)
            } else {
                advancedSidebar
            }
        } detail: {
            if interfaceMode == .simple {
                simpleDetail
            } else {
                advancedDetail
            }
        }
        .toolbar {
            if interfaceMode == .advanced {
                ToolbarItemGroup(placement: .primaryAction) {
                    Button("Smart Scan") { selectedSection = .smartScan }
                        .buttonStyle(.borderedProminent)
                        .tint(Color.nickAccent)
                        .help("Open Smart Scan")
                    Button("Scan a File…", action: chooseFileToScan)
                        .buttonStyle(.bordered)
                        .help("Choose a file or folder to scan")
                }
            }
            ToolbarItem(placement: .primaryAction) {
                Picker("View", selection: $interfaceMode) {
                    ForEach(InterfaceMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Switch between Simple and Advanced (⇧⌘A)")
                .accessibilityLabel("Interface mode")
            }
        }
        .tint(Color.nickAccent)
        .preferredColorScheme(resolvedColorScheme)
        .onAppear {
            WindowActivationDiagnostics.shared.record(.viewAppeared)
            NSApp.setActivationPolicy(.regular)
            (NSApp.delegate as? AppDelegate)?.openSettingsAction = {
                selectedSection = .settings
                simpleSelection = .settings
            }
            (NSApp.delegate as? AppDelegate)?.openMainWindowAction = { [openWindow] in
                openWindow(id: "main")
            }
        }
        // View disappearance is not a window close (SwiftUI can replace this
        // hierarchy while its window remains visible). MainWindowDelegate owns
        // the explicit close-to-menu-bar transition.
        .onReceive(NotificationCenter.default.publisher(for: .nickScanFileRequest)) { note in
            // Store the URL on the engine so the scanner view can pick it up
            // when it appears — avoids the race where the scanner view's
            // .onReceive hasn't registered yet during sidebar navigation.
            if let url = note.object as? URL {
                engine.pendingFinderScanURL = url
            }
            selectedSection = .scan
            simpleSelection = .scan
        }
        .onChange(of: notificationNavigation.alertID, initial: true) { _, _ in
            guard let alertID = notificationNavigation.take() else { return }
            engine.pendingNotificationAlertID = alertID
            selectedSection = .alerts
            simpleSelection = .activity
        }
        // Switching modes keeps the user on the equivalent page.
        .onChange(of: interfaceMode) { _, newMode in
            switch newMode {
            case .simple:
                simpleSelection = InterfaceModeRouting.simpleSection(for: selectedSection)
            case .advanced:
                selectedSection = InterfaceModeRouting.advancedSection(for: simpleSelection)
            }
        }
        .alert("Action not applied", isPresented: Binding(
            get: { engine.incidentActionRetryMessage != nil },
            set: { if !$0 { engine.cancelPendingIncidentAction() } }
        )) {
            Button("Retry") { engine.retryPendingIncidentAction() }
            Button("Cancel", role: .cancel) { engine.cancelPendingIncidentAction() }
        } message: {
            Text(engine.incidentActionRetryMessage ?? "Retry when protection reconnects.")
        }
    }

    private func chooseFileToScan() {
        let panel = NSOpenPanel()
        panel.prompt = "Scan"
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.begin { result in
            guard result == .OK, let url = panel.url else { return }
            engine.pendingFinderScanURL = url
            selectedSection = .scan
        }
    }

    // MARK: Advanced interface (the full 4.6 UI)

    private var advancedSidebar: some View {
        List(selection: $selectedSection) {
            SidebarNavItem(section: .overview, isSelected: selectedSection == .overview)
                .tag(SidebarSection.overview)
            SidebarNavItem(section: .smartScan, isSelected: selectedSection == .smartScan)
                .tag(SidebarSection.smartScan)

            Section("SECURITY") {
                SidebarNavItem(
                    section:    .alerts,
                    badge:      activeAlertCount,
                    isSelected: selectedSection == .alerts
                )
                .tag(SidebarSection.alerts)
                SidebarNavItem(section: .scan, isSelected: selectedSection == .scan).tag(SidebarSection.scan)
                SidebarNavItem(section: .quarantine, isSelected: selectedSection == .quarantine).tag(SidebarSection.quarantine)
            }

            Section("MONITORS") {
                SidebarNavItem(section: .systemAudit, isSelected: selectedSection == .systemAudit).tag(SidebarSection.systemAudit)
                SidebarNavItem(section: .integrity, badge: xpcClient.integrityViolations.count, isSelected: selectedSection == .integrity).tag(SidebarSection.integrity)
                SidebarNavItem(section: .network, isSelected: selectedSection == .network).tag(SidebarSection.network)
                SidebarNavItem(section: .processes, isSelected: selectedSection == .processes).tag(SidebarSection.processes)
                SidebarNavItem(section: .persistence, isSelected: selectedSection == .persistence).tag(SidebarSection.persistence)
            }

            Section("DIAGNOSTICS") {
                SidebarNavItem(section: .diagnostics, isSelected: selectedSection == .diagnostics).tag(SidebarSection.diagnostics)
                SidebarNavItem(section: .runtimeCompare, isSelected: selectedSection == .runtimeCompare).tag(SidebarSection.runtimeCompare)
                SidebarNavItem(section: .performance, isSelected: selectedSection == .performance).tag(SidebarSection.performance)
            }

            SidebarNavItem(section: .settings, isSelected: selectedSection == .settings)
                .tag(SidebarSection.settings)
        }
        .navigationSplitViewColumnWidth(min: 210, ideal: 250)
        .navigationTitle("Nick")
    }

    @ViewBuilder
    private var advancedDetail: some View {
        switch selectedSection ?? .overview {
        case .overview:    OverviewDetailView(selectedSection: $selectedSection)
        case .smartScan:   SmartScanDetailView()
        case .alerts:      AlertListView()
        case .scan:        ScannerDetailView()
        case .quarantine:  QuarantineView()
        case .systemAudit: SystemAuditView()
        case .integrity:   IntegrityView()
        case .network:     NetworkConnectionsView()
        case .processes:   ProcessListView()
        case .persistence: PersistenceDetailView()
        case .diagnostics: DiagnosticsView()
        case .runtimeCompare: RuntimeCompareView()
        case .performance: PerformanceView()
        case .settings:    SettingsView()
        }
    }

    // MARK: Simple interface

    @ViewBuilder
    private var simpleDetail: some View {
        switch simpleSelection ?? .home {
        case .home:       SimpleHomeView(selection: $simpleSelection)
        case .scan:       SimpleScanView()
        case .activity:   SimpleActivityView()
        case .protection: SimpleProtectionView()
        case .storage:    PerformanceView()
        case .integrity:  IntegrityView()
        case .settings:   SettingsView()
        }
    }
}

enum SidebarSection: String, CaseIterable, Identifiable, Hashable {
    case overview    = "Overview"
    case smartScan   = "Smart Scan"
    case alerts      = "Alerts"
    case scan        = "Scan"
    case quarantine  = "Quarantine"
    case systemAudit = "System Audit"
    case integrity   = "File Integrity"
    case network     = "Network"
    case processes   = "Processes"
    case persistence = "Persistence"
    case diagnostics = "Diagnostics"
    case runtimeCompare = "Runtime Compare"
    case performance = "Storage"
    case settings    = "Settings"

    var id: String { rawValue }

    var title: String { id }

    var icon: String {
        switch self {
        case .overview:    return "shield.checkered"
        case .smartScan:   return "sparkle.magnifyingglass"
        case .alerts:      return "exclamationmark.triangle.fill"
        case .scan:        return "doc.text.magnifyingglass"
        case .quarantine:  return "archivebox.fill"
        case .systemAudit: return "checkmark.shield"
        case .integrity:   return "doc.badge.clock"
        case .network:     return "network"
        case .processes:   return "cpu"
        case .persistence: return "arrow.triangle.2.circlepath"
        case .diagnostics: return "stethoscope"
        case .runtimeCompare: return "square.split.2x1"
        case .performance: return "gauge.medium"
        case .settings:    return "gearshape.fill"
        }
    }

    /// Accent tint for this section's IconTile in the sidebar.
    var tint: Color {
        switch self {
        case .overview:    return .nickAccent
        case .smartScan:   return .nickAccent
        case .alerts:      return .red
        case .scan:        return Color(NSColor.systemGray)
        case .quarantine:  return .orange
        case .systemAudit: return .green
        case .integrity:   return .teal
        case .network:     return .nickAccent
        case .processes:   return .purple
        case .persistence: return .orange
        case .diagnostics: return .cyan
        case .runtimeCompare: return .indigo
        case .performance: return .mint
        case .settings:    return Color(NSColor.systemGray)
        }
    }
}

// MARK: - Focus / DND detection

/// Returns `true` when macOS Do Not Disturb or any Focus mode is active.
///
/// Reads the `doNotDisturb` flag from the notification centre's shared defaults.
/// This covers legacy DND and Focus modes on macOS 12+.
private func isFocusModeActive() -> Bool {
    UserDefaults(suiteName: "com.apple.notificationcenterui")?.bool(forKey: "doNotDisturb") ?? false
}

// MARK: - SidebarNavItem

/// A sidebar list row with a plain SF Symbol icon and an optional alert count badge.
/// The selected row's icon uses the single Nick accent; others stay secondary.
private struct SidebarNavItem: View {

    let section:    SidebarSection
    var badge:      Int  = 0
    var isDisabled: Bool = false
    var isSelected: Bool = false

    var body: some View {
        Label {
            HStack {
                Text(section.title)
                    .font(.system(size: 13))
                Spacer()
                if badge > 0 {
                    Text("\(badge)")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(Color.statusRed))
                }
            }
        } icon: {
            Image(systemName: section.icon)
                .font(.system(size: 14))
                .foregroundStyle(isSelected ? Color.nickAccent : Color.secondary)
        }
        .disabled(isDisabled)
    }
}

// MARK: - SmartScanDetailView

/// Sidebar detail view for Smart Scan. Uses `SmartScanContentView` which
/// is self-contained: runs the scan on appear, handles individual fixes,
/// Fix All, and shows the summary inline.
private struct SmartScanDetailView: View {
    var body: some View {
        SmartScanContentView()
            .navigationTitle("Smart Scan")
    }
}

// MARK: - OverviewDetailView

/// Apple-native Overview screen: hero row → score card → status list →
/// protection summary → recent activity.
struct OverviewDetailView: View {

    @Binding var selectedSection: SidebarSection?
    @Environment(SecurityEngine.self) private var engine
    @Environment(ExtensionXPCClient.self) private var xpcClient
    @Environment(NetworkProtectionManager.self) private var networkProtection

    @AppStorage("deepScanIntervalSeconds") private var scanIntervalSeconds: Int = 300
    @State private var focusModeActive = false

    // MARK: - Derived

    private var auditIssues:       Int { engine.auditResults.filter { $0.status.requiresAttention }.count }
    private var persistenceIssues: Int { engine.persistenceItems.filter { $0.signingStatus?.isSuspicious == true }.count }
    private var processIssues:     Int { engine.processes.filter { $0.signingStatus == .unsigned || $0.signingStatus == .invalid }.count }
    private var networkIssues:     Int { engine.connections.filter { $0.isShellProcess && $0.isOutbound }.count }

    private struct AttentionItem: Identifiable {
        let id: String
        let title: String
        let detail: String
        let count: Int
        let section: SidebarSection
    }

    /// Root causes shown by the Overview headline. Related feature symptoms
    /// share one item; for example, a disconnected security extension also
    /// pauses Privacy Guard and Email Guard but should not be counted three
    /// times or left unexplained.
    private var attentionItems: [AttentionItem] {
        AttentionIssue.issues(
            endpointProtectionActive: endpointProtectionActive,
            auditIssues: auditIssues,
            persistenceIssues: persistenceIssues,
            processIssues: processIssues,
            networkIssues: networkIssues
        ).map { issue in
            AttentionItem(
                id: issue.id,
                title: issue.advancedTitle,
                detail: issue.advancedDetail,
                count: issue.count,
                section: issue.advancedSection
            )
        }
    }

    private var totalIssues: Int {
        attentionItems.reduce(0) { $0 + $1.count }
    }

    private var versionLabel: String {
        let version = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleShortVersionString"
        ) as? String ?? "Unknown"
        let build = Bundle.main.object(
            forInfoDictionaryKey: kCFBundleVersionKey as String
        ) as? String ?? "Unknown"
        return PrivateDiagnosticBuild.version(version) + " (" + build + ")"
    }

    private var statusLine: String {
        guard !engine.isScanning else { return "Scan in progress…" }
        var parts: [String] = []
        if let last = engine.lastScanDate {
            parts.append("Last scan \(last.formatted(.relative(presentation: .named)))")
        }
        let n = engine.totalThreatsDetected
        parts.append(n == 0 ? "No threats blocked" : "\(n) threat\(n == 1 ? "" : "s") blocked")
        parts.append(
            endpointProtectionActive
                ? "Real-time protection active"
                : "Real-time protection needs attention"
        )
        return parts.joined(separator: " · ")
    }

    /// Uses the same live extension heartbeat as Smart Scan. The former
    /// UserDefaults flag could remain false even after the extension deployed
    /// and verified its sentinels, making Overview contradict Smart Scan.
    ///
    /// Refreshed off the main thread by `refreshEndpointHealth()`. It used to
    /// be a computed property that read and parsed the heartbeat file several
    /// times during every view evaluation.
    @State private var endpointExtensionHealth: [String: Any]?

    private func refreshEndpointHealth() async {
        while !Task.isCancelled {
            await xpcClient.refreshExtensionHealth()
            endpointExtensionHealth = xpcClient.extensionHealth
            try? await Task.sleep(for: .seconds(5))
        }
    }

    private var endpointProtectionActive: Bool {
        SmartScanChecker.isEndpointSecurityActive(
            endpointExtensionHealth,
            now: Date().timeIntervalSince1970,
            bundledVersion: SmartScanChecker.bundledEndpointExtensionVersion
        )
    }

    private var ransomwareShieldActive: Bool {
        endpointProtectionActive &&
            (endpointExtensionHealth?["canaryCount"] as? Int ?? 0) > 0
    }

    // MARK: - Body

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                statusHeader
                if !attentionItems.isEmpty {
                    attentionSummary
                }
                featureTilesSection
                recentActivitySection
                protectionFooter
            }
            .padding(.horizontal, 24)
            .padding(.top, 18)
            .padding(.bottom, 14)
        }
        .background(Color.nickWindow)
        .navigationTitle("Overview")
        .task { await refreshEndpointHealth() }
        .onAppear {
            focusModeActive = isFocusModeActive()
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification)) { _ in
            focusModeActive = isFocusModeActive()
        }
    }

    // MARK: - Section 1: Status Header

    private var statusHeader: some View {
        let presentation = AdvancedOverviewProtectionStatusModel(
            status: engine.protectionStatus
        ).presentation
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 10) {
                Image(systemName: presentation.systemImage)
                    .font(.title2)
                    .foregroundStyle(presentation.tone.statusColor)
                    .accessibilityHidden(true)
                Text(presentation.displayText)
                    .font(.title2.bold())
            }
            Text(statusLine)
                .font(.subheadline)
                .foregroundStyle(Color.nickSecondaryText)
        }
        .accessibilityElement(children: .combine)
    }

    private var attentionSummary: some View {
        VStack(spacing: 8) {
            ForEach(attentionItems) { item in
                HStack(spacing: 12) {
                    Image(systemName: "exclamationmark.circle")
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(Color.nickWarningText)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(item.title)
                            .font(.system(size: 13, weight: .semibold))
                        Text(item.detail)
                            .font(.system(size: 12))
                            .lineLimit(2)
                    }
                    .foregroundStyle(Color.nickWarningText)
                    .accessibilityElement(children: .combine)
                    Spacer(minLength: 12)
                    Button(item.section == .smartScan ? "Review in Smart Scan" : "Review") {
                        selectedSection = item.section
                    }
                    .buttonStyle(.bordered)
                    .buttonBorderShape(.capsule)
                    .controlSize(.small)
                    .accessibilityHint("Opens \(item.section.rawValue)")
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
                .background(
                    RoundedRectangle(cornerRadius: NickLayout.insetCornerRadius, style: .continuous)
                        .fill(Color.nickWarningBackground)
                )
            }
        }
    }

    // MARK: - Section 2: Feature Tiles

    private struct FeatureTileItem {
        enum State {
            case on, off, paused
            /// Informational tiles (Performance, Quarantine) with their own chip word.
            case info(String)
        }

        let name:     String
        let icon:     String
        let section:  SidebarSection
        let subtitle: String
        let state:    State

        var chipText: String {
            switch state {
            case .on:              "On"
            case .off:             "Off"
            case .paused:          "Paused"
            case .info(let label): label
            }
        }

        /// (foreground, fill) shared by the icon tile and the chip.
        var colors: (Color, Color) {
            switch state {
            case .on:            (.nickAccent, .nickAccentTint)
            case .off, .paused:  (.nickWarningText, .nickWarningBackground)
            case .info:          (.nickSecondaryText, .nickNeutralTile)
            }
        }
    }

    private var featureTileItems: [FeatureTileItem] {
        let todayCount = xpcClient.events.filter {
            Calendar.current.isDateInToday($0.timestamp)
                && $0.metadata?["category"] != "test"
        }.count
        let rtpSub = !endpointProtectionActive
            ? "Waiting for security extension"
            : todayCount == 0 ? "Monitoring · no threats" : "\(todayCount) event\(todayCount == 1 ? "" : "s") today"

        let ransomState: FeatureTileItem.State = ransomwareShieldActive
            ? .on
            : (endpointProtectionActive ? .off : .paused)
        let ransomSub = ransomwareShieldActive
            ? "Sentinels active"
            : (endpointProtectionActive ? "Not enabled" : "Waiting for security extension")

        let qCount = xpcClient.quarantineRecords.count
        let qSub = qCount == 0 ? "Empty" : "Isolated and can’t run"

        let connCount = engine.connections.count
        let netSub = connCount == 0
            ? "No active connections"
            : "\(connCount) connection\(connCount == 1 ? "" : "s") active"

        let scamSub: String
        let scamState: FeatureTileItem.State
        switch networkProtection.state {
        case .loading:
            scamSub = "Checking filter status"
            scamState = .paused
        case .enabled:
            scamSub = "Monitoring phishing destinations"
            scamState = .on
        case .awaitingApproval:
            scamSub = "Approval required"
            scamState = .paused
        case .disabled:
            scamSub = "Not enabled"
            scamState = .off
        case .failed:
            scamSub = "Filter is not running"
            scamState = .off
        }

        let guardState: FeatureTileItem.State = endpointProtectionActive ? .on : .paused

        let privCount = xpcClient.privacyAlerts.count
        let privSub = !endpointProtectionActive
            ? "Waiting for security extension"
            : privCount == 0
                ? "Monitoring · no alerts"
                : "\(privCount) alert\(privCount == 1 ? "" : "s")"

        let emailCount = xpcClient.events.filter { $0.threatFamily == "EmailThreat" }.count
        let emailSub = !endpointProtectionActive
            ? "Waiting for security extension"
            : emailCount == 0
                ? "Monitoring · no threats"
                : "\(emailCount) threat\(emailCount == 1 ? "" : "s") detected"

        let perfBytes = engine.performanceMonitor?.totalReclaimableBytes ?? 0
        let perfSub: String
        if perfBytes == 0 {
            perfSub = "Not scanned yet"
        } else if perfBytes >= 1_000_000_000 {
            perfSub = String(format: "%.1f GB reclaimable", Double(perfBytes) / 1_000_000_000)
        } else {
            perfSub = String(format: "%.0f MB reclaimable", Double(perfBytes) / 1_000_000)
        }

        return [
            FeatureTileItem(name: "Real-Time Protection", icon: "shield",
                            section: .alerts,      subtitle: rtpSub,   state: guardState),
            FeatureTileItem(name: "Ransomware Shield",    icon: "lock.shield",
                            section: .alerts,      subtitle: ransomSub, state: ransomState),
            FeatureTileItem(name: "Network Monitor",      icon: "network",
                            section: .network,     subtitle: netSub,   state: .on),
            FeatureTileItem(name: "Scam Guardian",        icon: "globe.badge.chevron.backward",
                            section: .smartScan,   subtitle: scamSub,  state: scamState),
            FeatureTileItem(name: "Privacy Guard",        icon: "hand.raised",
                            section: .systemAudit, subtitle: privSub,  state: guardState),
            FeatureTileItem(name: "Email Guard",          icon: "envelope.badge.shield.half.filled",
                            section: .alerts,      subtitle: emailSub, state: guardState),
            FeatureTileItem(name: "Storage",              icon: "gauge.medium",
                            section: .performance, subtitle: perfSub,  state: .info("Scan")),
            FeatureTileItem(name: "Quarantine",           icon: "archivebox",
                            section: .quarantine,  subtitle: qSub,
                            state: .info("\(qCount) item\(qCount == 1 ? "" : "s")")),
        ]
    }

    private var featureTilesSection: some View {
        LazyVGrid(
            columns: Array(repeating: GridItem(.flexible(), spacing: 10), count: 4),
            spacing: 10
        ) {
            ForEach(featureTileItems, id: \.name) { tile in
                Button { selectedSection = tile.section } label: {
                    featureTile(tile)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("\(tile.name), \(tile.chipText). \(tile.subtitle)")
                .accessibilityHint("Opens \(tile.section.rawValue)")
            }
        }
    }

    private func featureTile(_ tile: FeatureTileItem) -> some View {
        let colors = tile.colors
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center) {
                Image(systemName: tile.icon)
                    .font(.system(size: 14, weight: .medium))
                    .foregroundStyle(colors.0)
                    .frame(width: 30, height: 30)
                    .background(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .fill(colors.1)
                    )
                Spacer(minLength: 6)
                StatusChip(text: tile.chipText, textColor: colors.0, fillColor: colors.1)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(tile.name)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(Color.textPrimary)
                    .lineLimit(1)
                Text(tile.subtitle)
                    .font(.system(size: 12))
                    .foregroundStyle(Color.nickSecondaryText)
                    .lineLimit(1)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .nickSurface(cornerRadius: 14)
        .contentShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }

    // MARK: - Section 3: Recent Activity

    private var recentActivitySection: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .firstTextBaseline) {
                Text("Recent activity")
                    .font(.system(size: 13, weight: .semibold))
                    .accessibilityAddTraits(.isHeader)
                Spacer()
                Button("View all") { selectedSection = .alerts }
                    .buttonStyle(.plain)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color.nickAccent)
            }
            .padding(.horizontal, 16)
            .padding(.top, 12)
            .padding(.bottom, 8)

            if engine.activityLog.events.isEmpty {
                Divider().opacity(0.4)
                Text("No activity yet. Nick is watching.")
                    .font(.system(size: 12))
                    .foregroundStyle(Color.nickSecondaryText)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 16)
                    .frame(height: 34)
            } else {
                ForEach(engine.activityLog.events.prefix(8)) { entry in
                    Divider().opacity(0.4)
                    activityRow(entry)
                }
            }
        }
        .padding(.bottom, 4)
        .frame(maxWidth: .infinity, alignment: .leading)
        .nickSurface(cornerRadius: 14)
    }

    private func activityRow(_ entry: ActivityEvent) -> some View {
        HStack(spacing: 10) {
            Text(compactTimestamp(entry.timestamp))
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundStyle(Color.nickSecondaryText)
                .frame(width: 40, alignment: .leading)
            Circle()
                .fill(activityColor(entry.iconColor))
                .frame(width: 8, height: 8)
                .frame(width: 18)
                .accessibilityHidden(true)
            Text(entry.title)
                .font(.system(size: 13))
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)
            Text(entry.repeatCount > 1 ? "Seen \(DisplayNumber.count(entry.repeatCount)) times" : "")
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundStyle(Color.nickSecondaryText)
                .frame(width: 70, alignment: .trailing)
            Text(entry.subtitle)
                .font(.system(size: 12))
                .foregroundStyle(Color.nickSecondaryText)
                .lineLimit(1)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(.horizontal, 16)
        .frame(height: 34)
        .accessibilityElement(children: .combine)
    }

    // MARK: - Section 4: Footer Stats

    private var protectionFooter: some View {
        HStack(spacing: 0) {
            footerStat(
                label: "Monitoring since",
                value: engine.monitoringSince.formatted(date: .abbreviated, time: .omitted)
            )
            footerDot()
            footerStat(label: "Total scans", value: engine.totalScanCount.formatted())
            footerDot()
            footerStat(label: "Threats blocked", value: engine.totalThreatsDetected.formatted())
            if focusModeActive {
                footerDot()
                HStack(spacing: 4) {
                    Image(systemName: "moon.fill")
                        .font(.system(size: 10))
                        .foregroundStyle(Color.statusOrange)
                    Text("Focus Mode on")
                        .font(.system(size: 11))
                        .foregroundStyle(Color.statusOrange)
                }
            }
            Spacer()
            footerStat(label: "Nick", value: versionLabel)
        }
    }

    private func footerStat(label: String, value: String) -> some View {
        HStack(spacing: 4) {
            Text("\(label):")
                .font(.system(size: 11))
                .foregroundStyle(Color.textTertiary)
            Text(value)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(Color.textSecondary)
        }
    }

    private func footerDot() -> some View {
        Text("·")
            .font(.system(size: 11))
            .foregroundStyle(Color.textTertiary)
            .padding(.horizontal, 8)
    }

    // MARK: - Helpers

    private func activityColor(_ string: String) -> Color {
        switch string {
        case "green":  return .nickAccent
        case "blue":   return .nickAccent
        case "yellow": return .nickWarningText
        case "red":    return .nickDangerText
        default:       return .nickSecondaryText
        }
    }

    private func compactTimestamp(_ date: Date) -> String {
        let age = Date().timeIntervalSince(date)
        if age < 60 { return "<1m" }
        let mins = Int(age / 60)
        if mins < 60 { return "\(mins)m" }
        let hrs = mins / 60
        if hrs < 24 { return "\(hrs)h" }
        return "\(hrs / 24)d"
    }
}

// MARK: - Deprecated helpers (kept for compiler — no longer used in Overview)

private struct MonitorCard: View {
    let title:           String
    let count:           Int
    let status:          String
    let statusColor:     Color
    let icon:            String
    let sparklineValues: [Int]
    let sparklineColor:  Color
    let action:          () -> Void

    var body: some View {
        Button(action: action) {
            HStack {
                VStack(alignment: .leading, spacing: NickSpacing.sm) {
                    Image(systemName: icon)
                        .font(.system(size: 20))
                        .foregroundStyle(Color.statusGreen)
                        .padding(8)
                        .background(Color.statusGreen.opacity(0.12))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    Text(title).font(.nickBodyMedium).foregroundStyle(Color.textPrimary)
                    HStack(spacing: NickSpacing.sm) {
                        Text("\(count)").font(.nickMono).foregroundStyle(Color.textPrimary)
                        Text("items").font(.nickBodySmall).foregroundStyle(Color.textSecondary)
                    }
                    HStack(spacing: NickSpacing.xs) {
                        Circle().fill(statusColor).frame(width: 6, height: 6)
                        Text(status).font(.nickCaption).foregroundStyle(statusColor)
                    }
                }
                Spacer()
                SparklineView(values: sparklineValues, color: sparklineColor)
                    .frame(width: 80, height: 40)
            }
            .padding(NickSpacing.lg)
            .background(Color.backgroundSecondary)
            .clipShape(RoundedRectangle(cornerRadius: NickLayout.cardCornerRadius))
        }
        .buttonStyle(.plain)
    }
}

private struct ProtectionSummaryView: View {
    let monitoringSince: Date
    let totalScans:      Int
    let threatsDetected: Int
    let lastScanDate:    Date?
    let nextScanIn:      Int
    let focusModeActive: Bool

    // Deprecated stub — rendering is handled directly inside OverviewDetailView.
    // Retained so that any existing call sites continue to compile without changes.
    var body: some View { EmptyView() }
}

private struct SummaryRow: View {
    let icon:  String
    let label: String
    let value: String
    // Deprecated stub — use the `summaryRow(label:value:)` helper on OverviewDetailView instead.
    var body: some View { EmptyView() }
}

private struct RecentActivityView: View {
    let events:    [ActivityEvent]
    let onViewAll: () -> Void
    // Deprecated stub — rendering is handled directly inside OverviewDetailView.recentActivityGroup.
    var body: some View { EmptyView() }
}

/// Full-width table of running processes with sortable columns.
struct ProcessListView: View {

    @Environment(SecurityEngine.self) private var engine
    @Environment(ExtensionXPCClient.self) private var xpcClient
    @State private var sortOrder = [KeyPathComparator<NickProcessInfo>(\NickProcessInfo.name)]
    @State private var searchText = ""
    @State private var viewMode = 0

    private var filtered: [NickProcessInfo] {
        let base = searchText.isEmpty
            ? engine.processes
            : engine.processes.filter {
                $0.name.localizedCaseInsensitiveContains(searchText) ||
                $0.path.localizedCaseInsensitiveContains(searchText)
            }
        return base.sorted(using: sortOrder)
    }

    private var flaggedCount: Int {
        engine.processes.filter { ProcessListView.threatLabel($0) != nil }.count
    }

    var body: some View {
        Group {
            if viewMode == 1 {
                ProcessTreeView()
            } else if filtered.isEmpty {
                ContentUnavailableView(
                    searchText.isEmpty ? "No Processes Available" : "No Matching Processes",
                    systemImage: searchText.isEmpty ? "cpu" : "magnifyingglass",
                    description: Text(
                        searchText.isEmpty
                            ? "Run a scan to load the current process list."
                            : "No process matches “\(searchText)”."
                    )
                )
            } else {
            Table(filtered, sortOrder: $sortOrder) {
                TableColumn("PID", value: \.pid) { p in
                    Text("\(p.pid)")
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(Color.textSecondary)
                }
                .width(60)

                TableColumn("Name", value: \.name) { p in
                    Text(p.name)
                        .foregroundStyle(Color.textPrimary)
                }
                .width(min: 120, ideal: 160)

                TableColumn("Path") { p in
                    Text(p.path.isEmpty ? "—" : p.path)
                        .font(.system(.body, design: .monospaced))
                        .foregroundStyle(Color.textTertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }

                TableColumn("Signing") { p in
                    Text(ProcessListView.signingText(p))
                        .foregroundStyle(ProcessListView.signingColor(p.signingStatus))
                }
                .width(min: 100, ideal: 130)

                TableColumn("Threat") { p in
                    HStack(spacing: 5) {
                        Circle()
                            .fill(ProcessListView.threatDotColor(p))
                            .frame(width: 6, height: 6)
                        Text(ProcessListView.threatDisplayText(p))
                            .font(.system(size: 12))
                            .foregroundStyle(ProcessListView.threatDotColor(p))
                    }
                }
                .width(80)

                TableColumn("Parent PID", value: \.parentPID) { p in
                    if let parentName = p.parentName {
                        Text("\(p.parentPID) (\(parentName))")
                            .foregroundStyle(Color.textSecondary)
                    } else {
                        Text("\(p.parentPID)")
                            .foregroundStyle(Color.textSecondary)
                    }
                }
                .width(min: 80, ideal: 110)
            }
            .searchable(text: $searchText, prompt: "Filter processes…")
            } // end else (List mode)
        }
        .navigationTitle("Processes")
        .navigationSubtitle("\(engine.processes.count) running · \(flaggedCount) flagged")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Picker("View", selection: $viewMode) {
                    Text("List").tag(0)
                    Text("Tree").tag(1)
                }
                .pickerStyle(.segmented)
                .frame(width: 140)
            }
        }
    }

    // MARK: - Process Helpers (static so Table closures can access them)

    static func signingColor(_ status: SigningStatus) -> Color {
        switch status {
        case .signed:             return .statusGreen
        case .adHoc:              return .statusYellow
        case .unsigned, .invalid: return .statusRed
        case .unknown, .pending:  return .textTertiary
        }
    }

    static func signingText(_ p: NickProcessInfo) -> String {
        guard p.signingStatus == .pending else { return p.signingStatus.displayName }
        return "Checking…"
    }

    static func threatLabel(_ p: NickProcessInfo) -> String? {
        ProcessScanner().riskAssessment(for: p)?.label
    }

    static func threatDotColor(_ p: NickProcessInfo) -> Color {
        guard let assessment = ProcessScanner().riskAssessment(for: p) else {
            return p.signingStatus == .unknown || p.signingStatus == .pending ? Color.textTertiary : Color.statusGreen
        }
        return assessment.severity >= .high ? Color.statusRed : Color.statusYellow
    }

    static func threatDisplayText(_ p: NickProcessInfo) -> String {
        if let label = threatLabel(p) { return label }
        switch p.signingStatus {
        case .pending: return "Checking…"
        case .unknown: return "Unavailable"
        default:       return "Clean"
        }
    }
}

// MARK: - PersistenceDetailView

/// Table of all detected persistence mechanisms.
struct PersistenceDetailView: View {

    @Environment(SecurityEngine.self) private var engine
    @State private var sortOrder    = [KeyPathComparator<PersistenceItem>(\PersistenceItem.name)]
    @State private var searchText   = ""
    @State private var persistenceFilter: PFilter = .all
    @State private var selectedItems = Set<PersistenceItem.ID>()
    @State private var itemToDelete: PersistenceItem? = nil
    @State private var showDeleteConfirmation = false
    @State private var showsStaleEntries = false

    enum PFilter: String, CaseIterable {
        case all      = "All"
        case verified = "Verified"
        case missing  = "Missing"
        case broken   = "Broken"
    }

    private var filtered: [PersistenceItem] {
        let base = searchText.isEmpty
            ? engine.persistenceItems
            : engine.persistenceItems.filter {
                $0.name.localizedCaseInsensitiveContains(searchText) ||
                $0.type.displayName.localizedCaseInsensitiveContains(searchText)
            }
        let segmented: [PersistenceItem]
        switch persistenceFilter {
        case .all:      segmented = base
        case .verified: segmented = base.filter { PersistenceDetailView.status(for: $0) == .verified }
        case .missing:  segmented = base.filter { PersistenceDetailView.status(for: $0) == .missing }
        case .broken:   segmented = base.filter { PersistenceDetailView.status(for: $0) == .broken }
        }
        return segmented.filter { !Self.isStale($0) && !Self.isUUIDOnlyHistorical($0) }
            .sorted(using: sortOrder)
    }

    private var staleEntries: [PersistenceItem] {
        engine.persistenceItems.filter(Self.isStale).sorted { $0.name < $1.name }
    }

    // Hero subtitle counts
    private var verifiedCount: Int { engine.persistenceItems.filter { PersistenceDetailView.status(for: $0) == .verified }.count }
    private var missingCount:  Int { engine.persistenceItems.filter { PersistenceDetailView.status(for: $0) == .missing  }.count }
    private var brokenCount:   Int { engine.persistenceItems.filter { PersistenceDetailView.status(for: $0) == .broken   }.count }

    var body: some View {
        VStack(spacing: 0) {
            // Hero row — filter picker sits on the right, inline with the title
            HStack(alignment: .center, spacing: 14) {
                IconTile(systemImage: "arrow.triangle.2.circlepath", tint: Color(NSColor.systemOrange), size: 56)
                VStack(alignment: .leading, spacing: 4) {
                    Text("Persistence")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(Color.textPrimary)
                    if engine.persistenceItems.isEmpty {
                        Text("Run a scan to check for persistent startup items.")
                            .font(.system(size: 13))
                            .foregroundStyle(Color.textSecondary)
                    } else {
                        Text("\(engine.persistenceItems.count) items · \(verifiedCount) verified · \(missingCount) missing · \(brokenCount) broken")
                            .font(.system(size: 13))
                            .foregroundStyle(Color.textSecondary)
                    }
                }
                Spacer()
                if !engine.persistenceItems.isEmpty {
                    Picker("Filter", selection: $persistenceFilter) {
                        ForEach(PFilter.allCases, id: \.self) { f in
                            Text(f.rawValue).tag(f)
                        }
                    }
                    .pickerStyle(.segmented)
                    .frame(width: 290)
                }
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 12)

            if engine.persistenceItems.isEmpty {
                emptyState
            } else {
                VStack(spacing: 0) {
                    if !staleEntries.isEmpty {
                        DisclosureGroup(isExpanded: $showsStaleEntries) {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("These records refer to files that are no longer on disk and are usually harmless historical evidence.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                ForEach(staleEntries) { item in
                                    Text(item.name).font(.caption.monospaced())
                                }
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .padding(.top, 8)
                        } label: {
                            Text("Stale entries (file no longer on disk) · \(DisplayNumber.count(staleEntries.count))")
                        }
                        .padding(.horizontal, 20)
                        .padding(.bottom, 10)
                    }
                    persistenceTable
                }
            }
        }
        .searchable(text: $searchText, placement: .toolbar, prompt: "Filter persistence items…")
        .navigationTitle("Persistence")
        .alert("Remove Launch Item", isPresented: $showDeleteConfirmation, presenting: itemToDelete) { item in
            Button("Remove \"\(item.name)\"", role: .destructive) {
                removeLaunchItem(item)
            }
            Button("Cancel", role: .cancel) {
                ///no need to do anythig
            }
        } message: { item in
            Text("This will delete the launch item and prevent it from running at startup. This cannot be undone.")
        }
    }

    // MARK: - Table (extracted to avoid type-checker timeout on complex multi-column Table)

    @ViewBuilder
    private var persistenceTable: some View {
        Table(filtered, selection: $selectedItems, sortOrder: $sortOrder) {
            TableColumn("Type") { (item: PersistenceItem) in
                Text(item.type.displayName)
                    .foregroundStyle(Color.textSecondary)
            }
            .width(min: 110, ideal: 130)

            TableColumn("Name", value: \.name) { (item: PersistenceItem) in
                Text(item.name)
                    .foregroundStyle(Color.textPrimary)
                    .lineLimit(1)
            }

            TableColumn("Executable") { (item: PersistenceItem) in
                let label: String = item.executablePath
                    .map { URL(fileURLWithPath: $0).lastPathComponent } ?? "—"
                Text(label)
                    .font(.system(.body, design: .monospaced))
                    .foregroundStyle(Color.textTertiary)
                    .lineLimit(1)
            }

            TableColumn("Signing") { (item: PersistenceItem) in
                let sigText: String = item.signingStatus?.displayName ?? "—"
                let sigColor: Color = item.signingStatus?.isSuspicious == true
                    ? Color.statusRed : Color.textSecondary
                Text(sigText).foregroundStyle(sigColor)
            }
            .width(min: 100, ideal: 130)

            TableColumn("Status") { (item: PersistenceItem) in
                let s = PersistenceDetailView.status(for: item)
                HStack(spacing: 5) {
                    Circle().fill(s.color).frame(width: 6, height: 6)
                    Text(s.shortLabel)
                        .font(.system(size: 12))
                        .foregroundStyle(s.color)
                }
            }
            .width(min: 90, ideal: 110)

            TableColumn("Scope") { (item: PersistenceItem) in
                let label: String = item.scope == .system ? "System" : "User"
                Text(label).foregroundStyle(Color.textSecondary)
            }
            .width(60)
        }
        .contextMenu(forSelectionType: PersistenceItem.ID.self) { (ids: Set<PersistenceItem.ID>) in
            if let id = ids.first, let item = filtered.first(where: { $0.id == id }) {
                let st = PersistenceDetailView.status(for: item)
                let canDelete = (st == .broken || st == .missing)
                    && item.scope == .user
                    && FileManager.default.isDeletableFile(atPath: item.path)

                Button("Show Plist in Finder") {
                    NSWorkspace.shared.selectFile(item.path, inFileViewerRootedAtPath: "")
                }

                if let exec = item.executablePath, FileManager.default.fileExists(atPath: exec) {
                    Button("Show Executable in Finder") {
                        NSWorkspace.shared.selectFile(exec, inFileViewerRootedAtPath: "")
                    }
                }

                Divider()

                if canDelete {
                    Button("Remove Launch Item", role: .destructive) {
                        itemToDelete = item
                        showDeleteConfirmation = true
                    }
                }

                Divider()

                Button("Copy Path") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(
                        item.executablePath ?? item.path,
                        forType: .string
                    )
                }
            }
        }
    }

    // MARK: - Helpers

    private func removeLaunchItem(_ item: PersistenceItem) {
        guard item.scope == .user,
              FileManager.default.isDeletableFile(atPath: item.path) else { return }
        try? FileManager.default.removeItem(atPath: item.path)
        Task { @MainActor in engine.runFullScan() }
    }

    // MARK: - Persistence Status

    enum PStatus {
        case verified, missing, unsigned, broken, hidden

        var label: String {
            switch self {
            case .verified: return "✓ Verified"
            case .missing:  return "⚠ Missing"
            case .unsigned: return "⚠ Unsigned"
            case .broken:   return "✕ Broken"
            case .hidden:   return "⚠ Hidden"
            }
        }

        var shortLabel: String {
            switch self {
            case .verified: return "Verified"
            case .missing:  return "Missing"
            case .unsigned: return "Unsigned"
            case .broken:   return "Broken"
            case .hidden:   return "Hidden"
            }
        }

        var color: Color {
            switch self {
            case .verified: return .statusGreen
            case .missing:  return .statusYellow
            case .unsigned: return .statusYellow
            case .broken:   return .statusRed
            case .hidden:   return .statusOrange
            }
        }
    }

    static func status(for item: PersistenceItem) -> PStatus {
        let fm = FileManager.default
        // Hidden directory in path
        if item.path.contains("/.") || (item.executablePath?.contains("/.") == true) {
            return .hidden
        }
        guard let execPath = item.executablePath else { return .missing }
        guard fm.fileExists(atPath: execPath) else { return .broken }
        guard let signing = item.signingStatus else { return .missing }
        if signing.isSuspicious { return .unsigned }
        return .verified
    }

    static func isStale(_ item: PersistenceItem) -> Bool {
        let fm = FileManager.default
        let sourceMissing = !fm.fileExists(atPath: item.path)
        let executableMissing = item.executablePath.map { !fm.fileExists(atPath: $0) } ?? true
        return sourceMissing && executableMissing
    }

    static func isUUIDOnlyHistorical(_ item: PersistenceItem) -> Bool {
        UUID(uuidString: item.name) != nil
            || UUID(uuidString: URL(fileURLWithPath: item.path).deletingPathExtension().lastPathComponent) != nil
    }

    private var emptyState: some View {
        ScrollView {
            VStack(spacing: 20) {
                Spacer(minLength: 40)
                IconTile(systemImage: "arrow.triangle.2.circlepath", tint: .orange, size: 64)
                VStack(spacing: 6) {
                    Text("No persistence items found")
                        .font(.system(size: 18, weight: .semibold))
                        .foregroundStyle(Color.textPrimary)
                    Text("Run a scan to check for persistent startup items.")
                        .font(.system(size: 13))
                        .foregroundStyle(Color.textSecondary)
                        .multilineTextAlignment(.center)
                }
                Spacer(minLength: 40)
            }
            .frame(maxWidth: .infinity)
            .padding(40)
        }
        .background(Color.backgroundPrimary)
    }
}

// MARK: - ThreatVerdict

/// Verdict assigned to each deep-scan YARA match after path + signature analysis.
enum ThreatVerdict: String, Sendable {
    case threat              = "Threat"
    case suspicious          = "Suspicious"
    case developmentArtifact = "Development artifact"
    case applicationData     = "Application data"
    case likelySafe          = "Likely safe"
}

// MARK: - ScannerDetailView
// Changes 8, 9, 10: drag-drop Nick Scan, inline Deep Scan, grouped results + export.

struct ScannerDetailView: View {

    @Environment(SecurityEngine.self) private var engine
    @Environment(ExtensionXPCClient.self) private var xpcClient

    // MARK: - Deep scan state
    @State private var onlyOnPower  = false
    @AppStorage("scanNotifyOnCompletion") private var notifyOnCompletion = true

    private var scanner: DeepScanner { engine.deepScanner }

    // MARK: - Scan File (specific file/folder picker) state
    @State private var fileScanURL:       URL?          = nil
    @State private var fileScanResults:   [YARAMatch]   = []
    @State private var isFileScanRunning: Bool          = false
    @State private var fileScanError:     String?       = nil
    @State private var fileScanCoverage: ManualScanOutcome?
    @State private var fileScanSummary:   FileScanSummary? = nil
    @State private var fileScanDuration:  TimeInterval  = 0
    @State private var showFileScanSheet: Bool          = false

    // MARK: - Ignore list (newline-delimited paths persisted in UserDefaults)
    private var ignoredPaths: Set<String> {
        engine.deepScanIgnoredPaths
    }

    // MARK: - Body

    var body: some View {
        if scanner.hasCompletedScan || scanner.wasCancelled {
            DeepScanResultsView(
                scanner:      scanner,
                ignoredPaths: ignoredPaths,
                onIgnore:     { path in addIgnored(path) },
                onNewScan:    { resetDeepScan() }
            )
        } else {
            mainView
        }
    }

    // MARK: - Main Scan View

    private var mainView: some View {
        ScrollView {
            VStack(spacing: 0) {
                // SCAN section — three action rows
                scanActionsGroup
                    .padding(.horizontal, 20)
                    .padding(.top, 20)
                    .padding(.bottom, 16)

                // Deep scan progress / paused state (inline, collapses when idle)
                if scanner.isScanning || scanner.isPaused {
                    deepScanProgressGroup
                        .padding(.horizontal, 20)
                        .padding(.bottom, 16)
                }

                // Options group
                optionsGroup
                    .padding(.horizontal, 20)
                    .padding(.bottom, 24)
            }
        }
        .background(Color.backgroundPrimary)
        .navigationTitle("Nick Scan")
        .onAppear {
            // Consume any pending Finder "Scan with Nick" URL that was stored
            // before this view appeared (fixes race with notification timing).
            if let pendingURL = engine.pendingFinderScanURL {
                engine.pendingFinderScanURL = nil
                startFileScan(url: pendingURL)
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .nickScanFileRequest)) { note in
            guard let url = note.object as? URL else { return }
            startFileScan(url: url)
        }
        .sheet(isPresented: $showFileScanSheet) {
            if let url = fileScanURL {
                FileScanResultsView(
                    url:        url,
                    results:    fileScanResults,
                    isScanning: isFileScanRunning,
                    error:      fileScanError,
                    summary:    fileScanSummary,
                    duration:   fileScanDuration,
                    coverage: fileScanCoverage
                )
            }
        }
    }

    // MARK: - Scan actions group

    private var scanActionsGroup: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("SCAN")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Color.textTertiary)
                .tracking(1)

            VStack(spacing: 0) {
                // Quick Scan row
                ScanActionRow(
                    icon: "bolt.fill", tint: .green,
                    title: "Quick Scan",
                    subtitle: "Scans Applications, Downloads, and all launch items",
                    buttonLabel: engine.isScanning ? "Scanning…" : "Run Scan",
                    isRunning: engine.isScanning,
                    action: { engine.runFullScan() }
                )

                Divider().padding(.leading, 58)

                // Scan File row
                ScanActionRow(
                    icon: "doc.viewfinder", tint: .purple,
                    title: "Scan File",
                    subtitle: "Pick any file or folder and scan it with YARA rules",
                    buttonLabel: isFileScanRunning ? "Scanning…" : "Choose…",
                    isRunning: isFileScanRunning,
                    action: { openFilePicker() }
                )

                Divider().padding(.leading, 58)

                // Deep Scan row
                ScanActionRow(
                    icon: "doc.text.magnifyingglass", tint: .nickAccent,
                    title: "Deep Scan",
                    subtitle: "Scans all executables and scripts across the system",
                    buttonLabel: deepScanButtonLabel,
                    isRunning: scanner.isScanning || scanner.isPaused,
                    action: {
                        if scanner.isScanning {
                            scanner.cancel()
                        } else {
                            Task { @MainActor in
                                let operationID = await xpcClient.beginStorageOperation(
                                    kind: .readOnlySecurityScan,
                                    scopedPaths: DeepScanner.standardScanRoots
                                )
                                scanner.start(
                                    onlyOnPower: onlyOnPower,
                                    ignoredPaths: ignoredPaths
                                ) { [engine] path in
                                    try await engine.scanWithCoverage(at: URL(fileURLWithPath: path))
                                } onCompletion: { [xpcClient] in
                                    guard let operationID else { return }
                                    await xpcClient.finishStorageOperation(
                                        operationID: operationID,
                                        itemCount: 0,
                                        bytesMoved: 0
                                    )
                                }
                            }
                        }
                    }
                )

            }
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.backgroundSecondary)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.borderSubtle, lineWidth: 0.5)
            )
        }
    }

    // MARK: - Deep scan progress (inline, shown while scanning/paused)

    private var deepScanProgressGroup: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("DEEP SCAN PROGRESS")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Color.textTertiary)
                .tracking(1)

            VStack(alignment: .leading, spacing: 10) {
                if scanner.isPaused {
                    HStack(spacing: 8) {
                        Image(systemName: "pause.circle.fill")
                            .foregroundStyle(Color.statusOrange)
                        Text("Paused — connect to AC power to continue")
                            .font(.system(size: 13))
                            .foregroundStyle(Color.textSecondary)
                        Spacer()
                    }
                } else if scanner.isIndexing {
                    // The walk and the scan run together; until the walk ends
                    // the total is unknown, so show live counts instead of a %.
                    ProgressView()
                        .progressViewStyle(.linear)
                    HStack {
                        Text("Found \(scanner.discoveredFiles.formatted()) files · checked \(scanner.scannedFiles.formatted())")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(Color.textSecondary)
                        Spacer()
                        Text(scanner.indexingLocation.isEmpty
                             ? "Finding files…"
                             : "Looking in \((scanner.indexingLocation as NSString).abbreviatingWithTildeInPath)")
                            .font(.system(size: 11))
                            .foregroundStyle(Color.textTertiary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    if scanner.threatsFound > 0 {
                        Label("\(scanner.threatsFound) findings need review", systemImage: "exclamationmark.triangle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(Color.statusRed)
                    }
                } else {
                    // Progress bar
                    GeometryReader { proxy in
                        ZStack(alignment: .leading) {
                            Capsule().fill(Color.backgroundTertiary).frame(height: 4)
                            Capsule()
                                .fill(Color.nickAccent)
                                .frame(width: max(4, proxy.size.width * scanner.progress), height: 4)
                                .animation(.linear(duration: 0.3), value: scanner.progress)
                        }
                    }
                    .frame(height: 4)

                    HStack {
                        Text("\(Int(scanner.progress * 100))% · \(scanner.scannedFiles.formatted()) / \(scanner.totalFiles.formatted()) files")
                            .font(.system(size: 12, design: .monospaced))
                            .foregroundStyle(Color.textSecondary)
                        Spacer()
                        if scanner.estimatedRemaining > 0 {
                            Text("~\(formatTime(scanner.estimatedRemaining)) remaining")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(Color.textTertiary)
                        }
                    }

                    Text(scanner.currentFile)
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(Color.textTertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)

                    if scanner.threatsFound > 0 {
                        Label("\(scanner.threatsFound) findings need review", systemImage: "exclamationmark.triangle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(Color.statusRed)
                    }
                }

                Button(scanner.isCancelling ? "Cancelling…" : "Cancel") {
                    scanner.cancel()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(scanner.isCancelling)
            }
            .padding(16)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.backgroundSecondary)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.borderSubtle, lineWidth: 0.5)
            )
        }
    }

    // MARK: - Options group

    private var optionsGroup: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("OPTIONS")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(Color.textTertiary)
                .tracking(1)

            VStack(spacing: 0) {
                // AC power toggle
                HStack(spacing: 12) {
                    IconTile(systemImage: "bolt.fill", tint: .green, size: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Only scan while on AC power")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(Color.textPrimary)
                        Text("Save battery during deep scans by pausing on battery power")
                            .font(.system(size: 11))
                            .foregroundStyle(Color.textSecondary)
                    }
                    Spacer()
                    Toggle("", isOn: $onlyOnPower)
                        .toggleStyle(.switch)
                        .labelsHidden()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)

                Divider().padding(.leading, 64)

                // Notify on completion toggle
                HStack(spacing: 12) {
                    IconTile(systemImage: "bell.fill", tint: .red, size: 36)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Notify when scan completes")
                            .font(.system(size: 13, weight: .medium))
                            .foregroundStyle(Color.textPrimary)
                        Text("Show a Notification Center alert with the results")
                            .font(.system(size: 11))
                            .foregroundStyle(Color.textSecondary)
                    }
                    Spacer()
                    Toggle("", isOn: $notifyOnCompletion)
                        .toggleStyle(.switch)
                        .labelsHidden()
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(Color.backgroundSecondary)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(Color.borderSubtle, lineWidth: 0.5)
            )

            Text("YARA-powered scanning. Rules are updated automatically.")
                .font(.system(size: 11))
                .foregroundStyle(Color.textTertiary)
                .padding(.top, 4)
        }
    }

    // MARK: - Drop zone (kept for DeepScanResultsView – no longer used as main UI)
    // Legacy: drag-and-drop target was replaced by the ScanActionRow quick-scan button.
    private var dropZone: some View { EmptyView() }

    // MARK: - Deep Scan section (legacy – replaced by scanActionsGroup)
    // The inline progress bar and action buttons supersede this separate section view.
    private var deepScanSection: some View { Color.clear }

    // MARK: - Deep Scan paused state (legacy – replaced by deepScanProgressGroup)
    // The paused state is now rendered inline inside deepScanProgressGroup.
    private var deepScanPaused: some View { Color.clear }

    // MARK: - Helpers

    private var deepScanButtonLabel: String {
        if scanner.isCancelling {
            return "Cancelling…"
        } else if scanner.isScanning {
            return "Scanning…"
        } else if scanner.isPaused {
            return "Paused"
        } else {
            return "Start"
        }
    }

    private func resetDeepScan() {
        scanner.resetResults()
    }

    private func addIgnored(_ path: String) {
        guard let authorization = xpcClient.requestProtectionModificationAuthorization() else { return }
        engine.authorizeNextSecuritySettingsWrite(with: authorization)
        var paths = ignoredPaths
        paths.insert(DeepScanner.canonicalPath(path))
        engine.deepScanIgnoredPaths = paths
    }

    // MARK: - Scan File helpers

    private func openFilePicker() {
        let panel = NSOpenPanel()
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        panel.message = "Choose a file or folder to scan with YARA rules"
        panel.prompt = "Scan"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        startFileScan(url: url)
    }

    private func startFileScan(url: URL) {
        fileScanURL       = url
        fileScanResults   = []
        fileScanError     = nil
        fileScanSummary   = nil
        fileScanCoverage  = nil
        fileScanDuration  = 0
        isFileScanRunning = true
        showFileScanSheet = true
        let start = Date()
        Task { @MainActor in
            let operationID = await xpcClient.beginStorageOperation(
                kind: .readOnlySecurityScan,
                scopedPaths: [url.path]
            )
            do {
                async let resultsTask = engine.scanWithCoverage(at: url)
                async let summaryTask = FileScanSummary.analyze(url: url)
                let (results, summary) = try await (resultsTask, summaryTask)
                fileScanResults = results.matches
                fileScanCoverage = results
                fileScanSummary = summary
            } catch {
                fileScanError = error.localizedDescription
            }
            if let operationID {
                await xpcClient.finishStorageOperation(
                    operationID: operationID,
                    itemCount: 0,
                    bytesMoved: 0
                )
            }
            fileScanDuration  = Date().timeIntervalSince(start)
            isFileScanRunning = false
        }
    }

    private func formatTime(_ t: TimeInterval) -> String {
        let total = Int(t)
        return String(format: "%d:%02d", total / 60, total % 60)
    }
}

// MARK: - ScanActionRow

/// An action row in the Scan view. Shows an IconTile, title, subtitle, and a small button.
private struct ScanActionRow: View {
    let icon:        String
    let tint:        Color
    let title:       String
    let subtitle:    String
    let buttonLabel: String
    let isRunning:   Bool
    let action:      () -> Void

    var body: some View {
        HStack(spacing: 12) {
            IconTile(systemImage: icon, tint: tint, size: 36)

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(Color.textPrimary)
                Text(subtitle)
                    .font(.system(size: 11))
                    .foregroundStyle(Color.textSecondary)
            }

            Spacer()

            Button(buttonLabel, action: action)
                .buttonStyle(.bordered)
                .controlSize(.small)
                .disabled(isRunning)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }
}

// MARK: - DeepScanResultsView
// Change 9: grouped results — Threats, Suspicious, Dev Artifacts (collapsed by default).

private struct DeepScanResultItem: Identifiable {
    let match: YARAMatch
    let count: Int

    var id: String { DeepScanner.matchKey(for: match) }
}

private struct DeepScanResultsView: View {

    let scanner:      DeepScanner
    let ignoredPaths: Set<String>
    let onIgnore:     (String) -> Void
    let onNewScan:    () -> Void

    @State private var showDevArtifacts  = false
    @State private var showAppData       = false

    // MARK: - Deduplication

    private var deduplicated: [DeepScanResultItem] {
        var counts:  [String: Int]       = [:]
        var first:   [String: YARAMatch] = [:]
        var ordered: [String]            = []
        for match in scanner.results {
            let key = DeepScanner.matchKey(for: match)
            if counts[key] == nil { ordered.append(key); first[key] = match }
            counts[key, default: 0] += 1
        }
        return ordered.compactMap { key in
            guard let match = first[key], let count = counts[key] else { return nil }
            return DeepScanResultItem(match: match, count: count)
        }
    }

    private var visible: [DeepScanResultItem] {
        deduplicated.filter { item in
            !DeepScanner.canIgnore(match: item.match)
                || !ignoredPaths.contains(DeepScanner.canonicalPath(item.match.filePath))
        }
    }

    private var threats: [DeepScanResultItem] {
        visible.filter { verdict(for: $0) == .threat }
    }

    private var suspicious: [DeepScanResultItem] {
        visible.filter { verdict(for: $0) == .suspicious }
    }

    private var devArtifacts: [DeepScanResultItem] {
        visible.filter {
            let value = verdict(for: $0)
            return value == .developmentArtifact || value == .likelySafe
        }
    }

    private var appDataItems: [DeepScanResultItem] {
        visible.filter { verdict(for: $0) == .applicationData }
    }

    private var actionableCount: Int { threats.count + suspicious.count }

    private func verdict(for item: DeepScanResultItem) -> ThreatVerdict {
        scanner.resultVerdicts[item.id] ?? .suspicious
    }

    // MARK: - Body

    var body: some View {
        VStack(spacing: 0) {
            // Back button + stats header
            VStack(alignment: .leading, spacing: NickSpacing.xs) {
                Button(action: onNewScan) {
                    Label("Back to Scan", systemImage: "chevron.left")
                        .font(.nickBodySmall)
                        .foregroundStyle(Color.statusBlue)
                }
                .buttonStyle(.plain)

                Divider().padding(.vertical, NickSpacing.xs)

                Text(scanner.wasCancelled || scanner.timeBudgetExceeded ? "Deep Scan stopped early" : "Deep Scan Results")
                    .font(.nickSubtitle)
                    .foregroundStyle(Color.textPrimary)
                Text("\(ManualScanOutcome(checkedFiles: scanner.scannedFiles, partiallyCheckedFiles: scanner.partiallyCheckedFiles, skippedEntries: scanner.skippedFiles).coverage) · \(scanner.results.count) raw rule match\(scanner.results.count == 1 ? "" : "es") · \(actionableCount) finding\(actionableCount == 1 ? "" : "s") need review · \(formatTime(scanner.elapsedTime))")
                    .font(.nickCaption)
                    .foregroundStyle(Color.textSecondary)
            }
            .padding(NickSpacing.lg)
            .background(Color.backgroundSecondary)

            Rectangle().fill(Color.borderSubtle).frame(height: 0.5)

            // Results
            ScrollView {
                VStack(alignment: .leading, spacing: NickSpacing.lg) {
                    resultSection(
                        title:   "Threats",
                        items:   threats,
                        color:   .statusRed,
                        emptyMessage: suspicious.isEmpty ? "No actionable findings" : nil
                    )

                    resultSection(
                        title:   "Suspicious",
                        items:   suspicious,
                        color:   .statusOrange,
                        emptyMessage: nil
                    )

                    // Dev artifacts collapsed by default.
                    VStack(alignment: .leading, spacing: NickSpacing.sm) {
                        Button(action: { showDevArtifacts.toggle() }) {
                            HStack(spacing: NickSpacing.sm) {
                                Text("── Development Artifacts (\(devArtifacts.count))")
                                    .font(.nickCaption)
                                    .foregroundStyle(Color.textTertiary)
                                Image(systemName: showDevArtifacts ? "chevron.up" : "chevron.down")
                                    .font(.system(size: 9))
                                    .foregroundStyle(Color.textTertiary)
                                Spacer()
                            }
                        }
                        .buttonStyle(.plain)

                        if showDevArtifacts {
                            ForEach(devArtifacts) { item in
                                ResultRow(
                                    match:      item.match,
                                    count:      item.count,
                                    verdict:    verdict(for: item),
                                    canIgnore:  DeepScanner.canIgnore(match: item.match),
                                    onIgnore:   { onIgnore(item.match.filePath) }
                                )
                                Divider().padding(.leading, NickSpacing.lg)
                            }
                        }
                    }

                    // Application data collapsed by default.
                    if !appDataItems.isEmpty {
                        VStack(alignment: .leading, spacing: NickSpacing.sm) {
                            Button(action: { showAppData.toggle() }) {
                                HStack(spacing: NickSpacing.sm) {
                                    Text("── Application Data (\(appDataItems.count))")
                                        .font(.nickCaption)
                                        .foregroundStyle(Color.textTertiary)
                                    Image(systemName: showAppData ? "chevron.up" : "chevron.down")
                                        .font(.system(size: 9))
                                        .foregroundStyle(Color.textTertiary)
                                    Spacer()
                                }
                            }
                            .buttonStyle(.plain)

                            if showAppData {
                                ForEach(appDataItems) { item in
                                    ResultRow(
                                        match:      item.match,
                                        count:      item.count,
                                        verdict:    verdict(for: item),
                                        canIgnore:  DeepScanner.canIgnore(match: item.match),
                                        onIgnore:   { onIgnore(item.match.filePath) }
                                    )
                                    Divider().padding(.leading, NickSpacing.lg)
                                }
                            }
                        }
                    }
                }
                .padding(NickSpacing.lg)
            }

            Rectangle().fill(Color.borderSubtle).frame(height: 0.5)

            // Action buttons
            HStack(spacing: NickSpacing.md) {
                Button("New Scan", action: onNewScan).buttonStyle(.borderedProminent)
                Button("Export Report") { exportReport() }.buttonStyle(.bordered)
                Spacer()
            }
            .padding(NickSpacing.lg)
            .background(Color.backgroundSecondary)
        }
        .navigationTitle("Scan Results")
    }

    // MARK: - Result section builder

    @ViewBuilder
    private func resultSection(
        title:        String,
        items:        [DeepScanResultItem],
        color:        Color,
        emptyMessage: String?
    ) -> some View {
        VStack(alignment: .leading, spacing: NickSpacing.sm) {
            Text("── \(title) (\(items.count))")
                .font(.nickCaption)
                .foregroundStyle(color)

            if items.isEmpty, let msg = emptyMessage {
                Text(msg)
                    .font(.nickBodySmall)
                    .foregroundStyle(Color.textTertiary)
                    .padding(.leading, NickSpacing.lg)
            } else {
                ForEach(items) { item in
                    ResultRow(
                        match:    item.match,
                        count:    item.count,
                        verdict:  verdict(for: item),
                        canIgnore: DeepScanner.canIgnore(match: item.match),
                        onIgnore: { onIgnore(item.match.filePath) }
                    )
                    Divider().padding(.leading, NickSpacing.lg)
                }
            }
        }
    }

    // MARK: - Export (Change 10)

    private func exportReport() {
        struct ExportResult: Encodable {
            var rule_name: String
            var severity: String
            var verdict: String
            var file_path: String
            var file_size: Int64
            var description: String
        }
        struct Report: Encodable {
            var scan_date: String
            var scan_duration_seconds: Int
            var files_scanned: Int
            var partially_checked: Int
            var unchecked: Int
            var stopped_early: Bool
            var nick_version: String
            var yara_version: String
            var results: [ExportResult]
        }

        let fm  = FileManager.default
        let iso = ISO8601DateFormatter()
        let rows: [ExportResult] = visible.map { item in
            let size  = (try? fm.attributesOfItem(atPath: item.match.filePath)[.size] as? Int64) ?? 0
            let sev   = item.match.metadata["severity"] ?? "UNKNOWN"
            let desc  = item.match.metadata["description"] ?? ""
            let verd  = verdict(for: item).rawValue
            return ExportResult(rule_name: item.match.ruleName, severity: sev, verdict: verd,
                                file_path: item.match.filePath, file_size: size, description: desc)
        }
        let version = Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "1.0"
        let report  = Report(
            scan_date:              iso.string(from: Date()),
            scan_duration_seconds:  Int(scanner.elapsedTime),
            files_scanned:          scanner.scannedFiles,
            partially_checked:      scanner.partiallyCheckedFiles,
            unchecked:              scanner.skippedFiles,
            stopped_early:          scanner.wasCancelled || scanner.timeBudgetExceeded,
            nick_version:           version,
            yara_version:           "4.5.2",
            results:                rows
        )

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        guard let data = try? encoder.encode(report) else { return }

        let panel = NSSavePanel()
        let today = DateFormatter.localizedString(from: Date(), dateStyle: .short, timeStyle: .none)
            .replacingOccurrences(of: "/", with: "-")
        panel.nameFieldStringValue = "nick-deep-scan-\(today).json"
        panel.allowedContentTypes  = [.json]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            try? data.write(to: url)
        }
    }

    private func formatTime(_ t: TimeInterval) -> String {
        let total = Int(t); return String(format: "%d:%02d", total / 60, total % 60)
    }
}

// MARK: - ResultRow

private struct ResultRow: View {

    let match:   YARAMatch
    let count:   Int
    let verdict: ThreatVerdict?
    let canIgnore: Bool
    let onIgnore: () -> Void

    var body: some View {
        HStack(alignment: .top, spacing: NickSpacing.sm) {
            Text("▸")
                .font(.nickBodySmall)
                .foregroundStyle(rowColor)
                .padding(.top, 1)
            VStack(alignment: .leading, spacing: NickSpacing.xs) {
                HStack(spacing: NickSpacing.sm) {
                    Text(count > 1 ? "\(match.ruleName) (Seen \(DisplayNumber.count(count)) times)" : match.ruleName)
                        .font(.nickBodyMedium)
                        .foregroundStyle(Color.textPrimary)
                    Spacer()
                    if let sev = match.metadata["severity"],
                       verdict != .applicationData && verdict != .likelySafe && verdict != .developmentArtifact {
                        Text(sev)
                            .font(.nickCaption)
                            .foregroundStyle(sevColor(sev))
                            .padding(.horizontal, NickSpacing.sm)
                            .padding(.vertical, NickSpacing.xs)
                            .background(sevColor(sev).opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: NickLayout.badgeCornerRadius))
                    }
                }
                if let v = verdict {
                    Text(v.rawValue)
                        .font(.nickCaption)
                        .foregroundStyle(Color.textSecondary)
                }
                if let desc = match.metadata["description"] {
                    Text(desc)
                        .font(.nickBodySmall)
                        .foregroundStyle(Color.textSecondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                // Third-party rule licenses require crediting the rule author.
                if let author = match.metadata["author"], !author.isEmpty {
                    Text("Rule by \(author)")
                        .font(.nickCaption)
                        .foregroundStyle(Color.textSecondary)
                }
                Text(match.filePath)
                    .font(.nickMonoSmall)
                    .foregroundStyle(Color.textTertiary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: NickSpacing.lg) {
                    Button("Show in Finder") {
                        NSWorkspace.shared.selectFile(match.filePath, inFileViewerRootedAtPath: "")
                    }
                    .font(.nickCaption)
                    .foregroundStyle(Color.statusBlue)
                    .buttonStyle(.plain)
                    if canIgnore {
                        Button("Ignore future matches at this path") { onIgnore() }
                            .font(.nickCaption)
                            .foregroundStyle(Color.textTertiary)
                            .buttonStyle(.plain)
                    }
                }
            }
        }
        .padding(.vertical, NickSpacing.sm)
    }

    private var rowColor: Color {
        switch verdict {
        case .threat:              return .statusRed
        case .suspicious, nil:     return .statusOrange
        case .developmentArtifact, .applicationData, .likelySafe: return .textTertiary
        }
    }

    private func sevColor(_ sev: String) -> Color {
        switch sev.uppercased() {
        case "HIGH":   return .statusRed
        case "MEDIUM": return .statusYellow
        case "LOW":    return .statusGreen
        default:       return .textTertiary
        }
    }
}
