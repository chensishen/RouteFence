import AppKit
import RouteGuardCore
import SwiftUI
import UniformTypeIdentifiers

public struct AppsView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @ViewState private var showAddCLISheet: Bool = false

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            topToolbar
            Divider()

            if coordinator.apps.isEmpty {
                emptyStateView
            } else {
                HSplitView {
                    appsListPane
                        .frame(minWidth: 280, idealWidth: 330, maxWidth: 420)

                    detailPane
                        .frame(minWidth: 380, maxWidth: .infinity, maxHeight: .infinity)
                }
            }
        }
        .sheet(isPresented: $showAddCLISheet) {
            AddCLIToolSheet(coordinator: coordinator)
        }
    }

    // MARK: - Top Toolbar

    private var topToolbar: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 2) {
                Text("围栏内应用")
                    .font(.system(size: 16, weight: .bold))
                let enabledCount = coordinator.apps.filter(\.enabled).count
                Text("共 \(coordinator.apps.count) 个应用 · 已加入围栏 \(enabledCount) 个")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            HStack(spacing: 7) {
                Text("围栏总开关")
                    .font(.system(size: 12, weight: .medium))
                Toggle("", isOn: Binding(
                    get: { coordinator.settings.masterEnabled },
                    set: { value in Task { await coordinator.toggleMasterEnabled(value) } }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(
                Color(nsColor: .controlBackgroundColor).opacity(0.9),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
            )

            HStack(spacing: 7) {
                Text("专属线路")
                    .font(.system(size: 12, weight: .medium))
                Toggle("", isOn: Binding(
                    get: { coordinator.settings.lineEnabled },
                    set: { value in Task { await coordinator.toggleLineEnabled(value) } }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.small)
                .disabled(!coordinator.settings.masterEnabled)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 6)
            .background(
                Color(nsColor: .controlBackgroundColor).opacity(0.9),
                in: RoundedRectangle(cornerRadius: 9, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 9, style: .continuous)
                    .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
            )

            Button {
                showAddCLISheet = true
            } label: {
                Label("添加 CLI", systemImage: "terminal")
            }
            .buttonStyle(.bordered)
            .controlSize(.regular)

            Button {
                presentAddAppPanel()
            } label: {
                Label("添加应用", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 13)
        .background(.bar)
    }

    // MARK: - Left Apps List

    private var appsListPane: some View {
        ScrollView {
            LazyVStack(spacing: 7) {
                ForEach(coordinator.apps) { app in
                    appRow(app)
                }
            }
            .padding(12)
        }
        .background(Color(nsColor: .underPageBackgroundColor).opacity(0.55))
    }

    private func appRow(_ app: ManagedApp) -> some View {
        let isSelected = coordinator.selectedAppID == app.id
        let badge = coordinator.badge(for: app)
        let today = coordinator.todayAppSummaries[app.id] ?? TrafficSummary(appID: app.id)
        let activeConns = coordinator.perAppActiveCounts[app.id] ?? 0

        return HStack(spacing: 11) {
            AppIconView(bundlePath: app.bundlePath, size: 34)

            VStack(alignment: .leading, spacing: 3.5) {
                HStack(spacing: 6) {
                    Text(app.name)
                        .font(.system(size: 13, weight: .semibold))
                        .lineLimit(1)
                    if app.isCLITool {
                        CLIToolTagPill()
                    }
                    AppBadgePill(badge: badge, compact: true)
                }

                Text(app.bundlePath)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)

                HStack(spacing: 8) {
                    Text("今日 ↑ \(RouteFenceFormatters.bytes(today.upBytes))  ↓ \(RouteFenceFormatters.bytes(today.downBytes))")
                        .font(.system(size: 10.5, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                    Text("· \(activeConns) 活跃")
                        .font(.system(size: 10.5, weight: activeConns > 0 ? .medium : .regular))
                        .monospacedDigit()
                        .foregroundStyle(activeConns > 0 ? Color.accentColor : Color.secondary)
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
            .controlSize(.small)
            .help(app.enabled ? "移出围栏" : "加入围栏")
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color(nsColor: .controlBackgroundColor).opacity(0.9))
        )
        .overlay(
            RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                .strokeBorder(
                    isSelected ? Color.accentColor.opacity(0.55) : AppleDesignTokens.hairlineBorder,
                    lineWidth: isSelected ? 1 : 0.5
                )
        )
        .appleHoverHighlight(cornerRadius: AppleDesignTokens.innerCornerRadius, hoverOpacity: isSelected ? 0 : 0.035)
        .shadow(color: Color.black.opacity(isSelected ? 0.06 : 0.03), radius: 4, x: 0, y: 1)
        .contentShape(Rectangle())
        .onTapGesture {
            coordinator.selectedAppID = app.id
        }
    }

    // MARK: - Detail Pane & Empty State

    @ViewBuilder
    private var detailPane: some View {
        if let app = coordinator.apps.first(where: { $0.id == coordinator.selectedAppID }) ?? coordinator.apps.first {
            AppDetailView(coordinator: coordinator, app: app)
                .id(app.id)
        } else {
            VStack(spacing: 8) {
                Image(systemName: "cursorarrow.click.2")
                    .font(.system(size: 28))
                    .foregroundStyle(.secondary)
                Text("在左侧选择一个应用查看实时连接、流量趋势与扩展路径")
                    .font(.callout)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private var emptyStateView: some View {
        VStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(
                        RadialGradient(
                            colors: [
                                Color.accentColor.opacity(0.18),
                                Color.teal.opacity(0.07),
                                Color.clear
                            ],
                            center: .center,
                            startRadius: 10,
                            endRadius: 72
                        )
                    )
                    .frame(width: 144, height: 144)

                RouteFenceIconView(
                    asset: .emptyFence,
                    fallbackSystemName: "shield.lefthalf.filled",
                    size: 88,
                    tint: .blue
                )
            }

            VStack(spacing: 6) {
                Text("围栏内尚无应用")
                    .font(.title3.weight(.semibold))

                Text("添加 `.app` 应用或命令行工具（Claude Code、Antigravity CLI、Codex CLI 等）并开启「加入围栏」后，其全部 TCP / UDP / DNS 流量将仅经由专属 WireGuard 线路通行；线路或 VPN 失效时自动封闭断网，绝不回退本地直连。")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 480)
            }

            HStack(spacing: 10) {
                Button {
                    presentAddAppPanel()
                } label: {
                    Label("添加应用 (.app)", systemImage: "plus")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)

                Button {
                    showAddCLISheet = true
                } label: {
                    Label("添加命令行工具", systemImage: "terminal")
                }
                .buttonStyle(.bordered)
                .controlSize(.large)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(24)
    }

    // MARK: - NSOpenPanel

    private func presentAddAppPanel() {
        let panel = NSOpenPanel()
        panel.title = "选择要加入围栏的应用程序"
        panel.prompt = "加入围栏"
        panel.directoryURL = URL(fileURLWithPath: "/Applications", isDirectory: true)
        panel.allowedContentTypes = [.applicationBundle]
        panel.allowsMultipleSelection = true
        panel.canChooseDirectories = false
        panel.canChooseFiles = true

        if panel.runModal() == .OK {
            let urls = panel.urls
            Task {
                for url in urls {
                    await coordinator.addApp(bundleURL: url)
                }
            }
        }
    }
}
