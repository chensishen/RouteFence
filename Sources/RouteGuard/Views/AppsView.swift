import AppKit
import RouteGuardCore
import SwiftUI
import UniformTypeIdentifiers

public struct AppsView: View {
    @ObservedObject public var coordinator: AppCoordinator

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

            HStack(spacing: 6) {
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
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 7))

            HStack(spacing: 6) {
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
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color.primary.opacity(0.04), in: RoundedRectangle(cornerRadius: 7))

            Button {
                presentAddAppPanel()
            } label: {
                Label("添加应用", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.regular)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    // MARK: - Left Apps List

    private var appsListPane: some View {
        ScrollView {
            LazyVStack(spacing: 6) {
                ForEach(coordinator.apps) { app in
                    appRow(app)
                }
            }
            .padding(12)
        }
        .background(Color(nsColor: .controlBackgroundColor).opacity(0.5))
    }

    private func appRow(_ app: ManagedApp) -> some View {
        let isSelected = coordinator.selectedAppID == app.id
        let badge = coordinator.badge(for: app)
        let today = coordinator.todayAppSummaries[app.id] ?? TrafficSummary(appID: app.id)
        let activeConns = coordinator.perAppActiveCounts[app.id] ?? 0

        return HStack(spacing: 10) {
            AppIconView(bundlePath: app.bundlePath, size: 32)

            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(app.name)
                        .font(.system(size: 13, weight: .semibold))
                        .lineLimit(1)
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
                        .foregroundStyle(.secondary)
                    Text("· \(activeConns) 活跃")
                        .font(.system(size: 10.5))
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
        .padding(10)
        .background(
            RoundedRectangle(cornerRadius: 8)
                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8)
                .strokeBorder(isSelected ? Color.accentColor.opacity(0.6) : Color.secondary.opacity(0.15), lineWidth: 1)
        )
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
        VStack(spacing: 14) {
            Image(systemName: "shield.lefthalf.filled")
                .font(.system(size: 42))
                .foregroundStyle(.secondary)

            Text("围栏内尚无应用")
                .font(.title3.weight(.semibold))

            Text("添加 `.app` 并开启「加入围栏」后，该应用的全部 TCP / UDP / DNS 流量将仅经由专属 WireGuard 线路通行；线路或 VPN 失效时自动封闭断网，绝不回退本地直连。")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 460)

            Button {
                presentAddAppPanel()
            } label: {
                Label("添加第一个应用", systemImage: "plus")
            }
            .buttonStyle(.borderedProminent)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding()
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
