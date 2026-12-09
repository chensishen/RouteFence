import AppKit
import RouteGuardCore
import SwiftUI

public struct MenuBarView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @Environment(\.openWindow) private var openWindow

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            statusHeader
            Divider()
                .opacity(0.6)
            coreTogglesSection
            Divider()
                .opacity(0.6)
            fencedAppsSection
            Divider()
                .opacity(0.6)
            footerActions
        }
        .frame(width: 348)
        .background(.ultraThinMaterial)
        .onAppear {
            coordinator.openMainWindowAction = {
                openWindow(id: "main")
            }
        }
    }

    // MARK: - Top Status Header

    private var statusHeader: some View {
        let eval = coordinator.protectionEvaluation
        let activeColor = coordinator.isTransitionBlocking ? Color.purple : eval.statusLight.swiftUIColor
        return HStack(spacing: 11) {
            ZStack(alignment: .bottomTrailing) {
                RouteFenceIconView(
                    asset: .brand,
                    fallbackSystemName: "shield.lefthalf.filled",
                    size: 22,
                    tint: activeColor
                )
                .frame(width: 32, height: 32)
                .background(activeColor.opacity(0.14), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .strokeBorder(activeColor.opacity(0.24), lineWidth: 0.5)
                )

                Circle()
                    .fill(activeColor)
                    .frame(width: 9, height: 9)
                    .shadow(color: activeColor.opacity(0.6), radius: 3)
                    .overlay(
                        Circle()
                            .strokeBorder(Color(nsColor: .windowBackgroundColor), lineWidth: 1.5)
                    )
                    .offset(x: 2, y: 2)
            }

            VStack(alignment: .leading, spacing: 2.5) {
                HStack(spacing: 6) {
                    Text("RouteFence 线路围栏")
                        .font(.system(size: 12.5, weight: .semibold))
                    Spacer()
                    Text(vpnTagText)
                        .font(.system(size: 10, weight: .semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(vpnTagColor.opacity(0.14), in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(vpnTagColor.opacity(0.24), lineWidth: 0.5)
                        )
                        .foregroundStyle(vpnTagColor)
                }

                if coordinator.isTransitionBlocking {
                    Text("正在安全切换线路（围栏封闭保护中）...")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(.purple)
                } else {
                    Text(coordinator.menuBarSummaryHeadline)
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(eval.statusLight.swiftUIColor)
                }

                if !coordinator.isTransitionBlocking && !eval.detail.isEmpty {
                    Text(eval.detail)
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
            }
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 12)
    }

    private var vpnTagText: String {
        if coordinator.isTransitionBlocking {
            return "切换保护中"
        }
        if coordinator.health.isVPNActive {
            return coordinator.health.rulesValid && coordinator.health.isRuleMode ? "VPN 在线" : "VPN 开·规则异常"
        }
        if coordinator.protectionEvaluation.isGuardianActivelyBlocking {
            return "守护封闭中"
        }
        return "VPN 离线"
    }

    private var vpnTagColor: Color {
        if coordinator.isTransitionBlocking {
            return .purple
        }
        if coordinator.health.isVPNActive {
            return (coordinator.health.rulesValid && coordinator.health.isRuleMode) ? .green : .orange
        }
        return coordinator.protectionEvaluation.isGuardianActivelyBlocking ? .purple : .secondary
    }

    // MARK: - Core Switches

    private var coreTogglesSection: some View {
        let clientName = coordinator.settings.accessMode.shortDisplayName
        let outboundLabel = coordinator.settings.wgOutboundName.isEmpty
            ? "未指定出站"
            : coordinator.settings.wgOutboundName
        let followModeTag = coordinator.settings.autoFollowActiveNode ? "智能跟随" : "严格锁定"

        return VStack(spacing: 7) {
            HStack {
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("围栏总开关")
                        .font(.system(size: 12.5, weight: .medium))
                    Text(coordinator.settings.masterEnabled ? "围栏防护已启用 · \(clientName)（\(followModeTag)）" : "已暂停围栏，所有应用恢复默认网络")
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { coordinator.settings.masterEnabled },
                    set: { newValue in
                        Task { await coordinator.toggleMasterEnabled(newValue) }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7.5)
            .background(
                Color(nsColor: .controlBackgroundColor).opacity(0.75),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
            )

            HStack {
                VStack(alignment: .leading, spacing: 1.5) {
                    Text("专属线路（\(clientName) · \(outboundLabel)）")
                        .font(.system(size: 12.5, weight: .medium))
                        .lineLimit(1)
                    if coordinator.isTransitionBlocking {
                        Text("正在安全切换线路（围栏封闭保护中）...")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.purple)
                    } else {
                        Text(coordinator.settings.lineEnabled ? "围栏内应用仅经专属代理线路通行" : "线路已关闭，围栏内应用已封闭断网")
                            .font(.system(size: 10.5))
                            .foregroundStyle(coordinator.settings.lineEnabled ? Color.secondary : Color.purple)
                    }
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { coordinator.settings.lineEnabled },
                    set: { newValue in
                        Task { await coordinator.toggleLineEnabled(newValue) }
                    }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!coordinator.settings.masterEnabled)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7.5)
            .background(
                Color(nsColor: .controlBackgroundColor).opacity(0.75),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
            )
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
    }

    // MARK: - Quick Fenced Apps List

    private var fencedAppsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text("围栏内应用")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                Spacer()
                let enabledCount = coordinator.apps.filter(\.enabled).count
                Text("已加入 \(enabledCount) / \(coordinator.apps.count)")
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
            }
            .padding(.horizontal, 14)
            .padding(.top, 8)

            if coordinator.apps.isEmpty {
                VStack(spacing: 4) {
                    Text("尚未添加围栏内应用")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                    Button("打开主窗口添加应用") {
                        openMainWindow()
                    }
                    .buttonStyle(.link)
                    .font(.system(size: 11.5))
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 18)
            } else {
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(coordinator.apps) { app in
                            menuAppRow(app)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.bottom, 8)
                }
                .frame(maxHeight: 260)
            }
        }
    }

    private func menuAppRow(_ app: ManagedApp) -> some View {
        let badge = coordinator.badge(for: app)
        let today = coordinator.todayAppSummaries[app.id] ?? TrafficSummary(appID: app.id)
        let activeConns = coordinator.perAppActiveCounts[app.id] ?? 0

        return HStack(spacing: 8) {
            AppIconView(bundlePath: app.bundlePath, size: 24)

            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 5) {
                    Text(app.name)
                        .font(.system(size: 12, weight: .medium))
                        .lineLimit(1)
                    if app.isCLITool {
                        CLIToolTagPill()
                    }
                    AppBadgePill(badge: badge, compact: true)
                }

                HStack(spacing: 8) {
                    Text("↑ \(RouteFenceFormatters.bytes(today.upBytes))  ↓ \(RouteFenceFormatters.bytes(today.downBytes))")
                        .font(.system(size: 10, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                    Text("· \(activeConns) 连接")
                        .font(.system(size: 10))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }

            Spacer(minLength: 4)

            Toggle("", isOn: Binding(
                get: { app.enabled },
                set: { newValue in
                    Task { await coordinator.setAppEnabled(app, enabled: newValue) }
                }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.mini)
            .help(app.enabled ? "移出围栏" : "加入围栏")
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 6.5)
        .background(
            Color(nsColor: .controlBackgroundColor).opacity(0.75),
            in: RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
        )
        .appleHoverHighlight(cornerRadius: AppleDesignTokens.controlCornerRadius, hoverOpacity: 0.04)
    }

    // MARK: - Footer

    private var footerActions: some View {
        HStack {
            Button {
                openMainWindow()
            } label: {
                Label("打开主窗口", systemImage: "macwindow")
                    .font(.system(size: 12))
            }
            .buttonStyle(.borderless)

            Spacer()

            Button(role: .destructive) {
                NSApp.terminate(nil)
            } label: {
                Text("退出 RouteFence (⌘Q)")
                    .font(.system(size: 12))
            }
            .buttonStyle(.borderless)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
        .background(.regularMaterial)
    }

    private func openMainWindow() {
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}
