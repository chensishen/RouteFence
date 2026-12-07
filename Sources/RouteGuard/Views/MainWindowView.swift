import AppKit
import RouteGuardCore
import SwiftUI

public struct MainWindowView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @Environment(\.openWindow) private var openWindow

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        HStack(spacing: 0) {
            sidebar
                .frame(width: 200)
                .background(Color(nsColor: .windowBackgroundColor))

            Divider()

            VStack(spacing: 0) {
                topBanners
                tabContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .sheet(isPresented: $coordinator.showOnboardingSheet) {
            OnboardingWizardView(coordinator: coordinator)
        }
        .onAppear {
            coordinator.openMainWindowAction = {
                openWindow(id: "main")
            }
        }
    }

    // MARK: - 200px Fixed Sidebar

    private var sidebar: some View {
        VStack(alignment: .leading, spacing: 0) {
            // Brand Header
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "shield.lefthalf.filled")
                        .font(.system(size: 20, weight: .semibold))
                        .foregroundStyle(coordinator.protectionEvaluation.statusLight.swiftUIColor)

                    VStack(alignment: .leading, spacing: 1) {
                        Text("RouteFence")
                            .font(.system(size: 14, weight: .bold))
                        Text("线路围栏")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    }
                }

                HStack(spacing: 6) {
                    Circle()
                        .fill(coordinator.protectionEvaluation.statusLight.swiftUIColor)
                        .frame(width: 8, height: 8)
                    Text(coordinator.menuBarSummaryHeadline)
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(coordinator.protectionEvaluation.statusLight.swiftUIColor.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }
            .padding(14)

            Divider()

            // Navigation Tabs
            VStack(spacing: 4) {
                ForEach(MainTab.allCases) { tab in
                    sidebarTabButton(tab)
                }
            }
            .padding(10)

            Spacer()

            Divider()

            // Bottom Wizard Trigger & Quick Info
            VStack(alignment: .leading, spacing: 8) {
                if !coordinator.settings.wgOutboundName.isEmpty {
                    HStack(spacing: 5) {
                        Image(systemName: "arrow.triangle.branch")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                        Text(coordinator.settings.wgOutboundName)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Button {
                    coordinator.showOnboardingSheet = true
                } label: {
                    Label("打开配置向导", systemImage: "wand.and.stars")
                        .font(.system(size: 12))
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(12)
        }
    }

    private func sidebarTabButton(_ tab: MainTab) -> some View {
        let isSelected = coordinator.selectedTab == tab
        let alertBadgeCount: Int = {
            guard tab == .diagnostics else { return 0 }
            return coordinator.bypassFindings.count + coordinator.offRouteAppIDs.count
        }()

        return Button {
            coordinator.selectedTab = tab
            if tab == .stats {
                Task { await coordinator.refreshStats(for: coordinator.selectedStatsRange) }
            } else if tab == .diagnostics {
                Task { await coordinator.refreshAlerts() }
            }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: tab.systemImage)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                    .frame(width: 18)
                Text(tab.rawValue)
                    .font(.system(size: 13, weight: isSelected ? .semibold : .regular))
                Spacer()
                if alertBadgeCount > 0 {
                    Text("\(alertBadgeCount)")
                        .font(.system(size: 10, weight: .bold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 1)
                        .background(Color.red, in: Capsule())
                        .foregroundStyle(.white)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 8)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 7)
                    .fill(isSelected ? Color.accentColor.opacity(0.16) : Color.clear)
            )
            .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - Top Status Banners (Section 10 & A.4 #5, K5 Compliant)

    private var topBanners: some View {
        VStack(spacing: 0) {
            // 1. DMG / App Translocation Relocation Banner
            if let relocationMessage = coordinator.bundleEnvironment.relocationBannerMessage {
                StatusBannerRow(
                    icon: "folder.badge.questionmark",
                    color: .blue,
                    title: "运行位置提示",
                    message: relocationMessage
                ) {
                    EmptyView()
                }
            }

            // 2. Guardian Binary Update Banner
            if coordinator.guardianInstallState == .updateRequired {
                StatusBannerRow(
                    icon: "arrow.triangle.2.circlepath.circle.fill",
                    color: .orange,
                    title: "内置围栏守护需要更新授权",
                    message: "应用包内的 RouteGuardDaemon / mihomo 已更新，请重新完成一次管理员授权以同步最新守护组件。"
                ) {
                    Button {
                        Task { await coordinator.updateGuardianBinary() }
                    } label: {
                        if coordinator.isAuthorizingGuardian {
                            HStack(spacing: 6) {
                                ProgressView()
                                    .controlSize(.small)
                                Text("正在更新授权...")
                            }
                        } else {
                            Text("立即更新授权")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(coordinator.isAuthorizingGuardian)
                }
            }

            // 3. Protection State Banners (Orange / Purple / Red — NEVER any 应急放行 / 临时放行 button!)
            protectionStateBanner

            // 4. Operational Notice / Error Feedback
            if let notice = coordinator.bannerNotice {
                StatusBannerRow(
                    icon: "checkmark.circle.fill",
                    color: .green,
                    title: "操作完成",
                    message: notice
                ) {
                    Button {
                        coordinator.bannerNotice = nil
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .buttonStyle(.borderless)
                }
            }

            if let errorMessage = coordinator.lastErrorMessage {
                StatusBannerRow(
                    icon: "exclamationmark.triangle.fill",
                    color: .red,
                    title: "操作提示",
                    message: errorMessage
                ) {
                    Button {
                        coordinator.lastErrorMessage = nil
                    } label: {
                        Image(systemName: "xmark")
                    }
                    .buttonStyle(.borderless)
                }
            }
        }
    }

    @ViewBuilder
    private var protectionStateBanner: some View {
        let eval = coordinator.protectionEvaluation

        if !coordinator.settings.masterEnabled {
            // Orange banner: 围栏已暂停
            StatusBannerRow(
                icon: "pause.circle.fill",
                color: .orange,
                title: "围栏已暂停",
                message: "围栏总开关已关闭，所有应用均已恢复默认网络通行。"
            ) {
                Button("恢复围栏") {
                    Task { await coordinator.toggleMasterEnabled(true) }
                }
                .buttonStyle(.borderedProminent)
                .tint(.orange)
                .controlSize(.small)
            }
        } else if eval.statusLight == .purple {
            // Purple banner: 专属线路已关 / 出站不合规自动封闭 / VPN 离线或规则异常但守护正在封闭
            StatusBannerRow(
                icon: "lock.shield.fill",
                color: .purple,
                title: eval.headline,
                message: eval.detail
            ) {
                HStack(spacing: 6) {
                    if !coordinator.settings.lineEnabled {
                        Button("开启专属线路") {
                            Task { await coordinator.toggleLineEnabled(true) }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.purple)
                        .controlSize(.small)
                    } else if case .vpnActiveRulesInvalid = eval.state {
                        Button("一键修复规则") {
                            Task { _ = await coordinator.applyOneClickRepair() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.purple)
                        .controlSize(.small)
                        .disabled(coordinator.isPatchingConfig)
                    } else if case .lineDownBlocked = eval.state {
                        Button("前往设置检查出站") {
                            coordinator.selectedTab = .settings
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                }
            }
        } else if eval.statusLight == .red {
            // Red banner ONLY when protection failed AND Guardian is NOT active (NO 应急放行 / 临时放行!)
            StatusBannerRow(
                icon: "xmark.shield.fill",
                color: .red,
                title: "保护失效 · \(eval.headline)",
                message: eval.detail
            ) {
                HStack(spacing: 6) {
                    if case .vpnActiveRulesInvalid = eval.state {
                        Button("一键修复规则") {
                            Task { _ = await coordinator.applyOneClickRepair() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)
                        .disabled(coordinator.isPatchingConfig)
                    }
                    if coordinator.guardianInstallState == .notInstalled && coordinator.settings.onCoreDown == .blockNetwork {
                        Button("启用内置围栏守护") {
                            Task { await coordinator.authorizeGuardian() }
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.red)
                        .controlSize(.small)
                        .disabled(coordinator.isAuthorizingGuardian)
                    }
                    Button("查看诊断") {
                        coordinator.selectedTab = .diagnostics
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
    }

    // MARK: - Tab Content

    @ViewBuilder
    private var tabContent: some View {
        switch coordinator.selectedTab {
        case .apps:
            AppsView(coordinator: coordinator)
        case .stats:
            StatsView(coordinator: coordinator)
        case .diagnostics:
            DiagnosticsView(coordinator: coordinator)
        case .settings:
            SettingsView(coordinator: coordinator)
        }
    }
}

private struct StatusBannerRow<Actions: View>: View {
    let icon: String
    let color: Color
    let title: String
    let message: String
    @ViewBuilder let actions: () -> Actions

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image(systemName: icon)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(color)

                VStack(alignment: .leading, spacing: 1) {
                    Text(title)
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundStyle(color)
                    Text(message)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.primary.opacity(0.85))
                        .lineLimit(2)
                }

                Spacer(minLength: 8)

                actions()
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 9)
            .background(color.opacity(0.11))

            Divider()
        }
    }
}
