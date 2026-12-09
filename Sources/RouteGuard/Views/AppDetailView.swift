import AppKit
import Charts
import RouteGuardCore
import SwiftUI

public struct AppDetailView: View {
    @ObservedObject public var coordinator: AppCoordinator
    public let app: ManagedApp

    @ViewState private var detailRange: StatsRange = .today
    @ViewState private var metrics = AppDetailMetrics()
    @ViewState private var newExtraPath: String = ""
    @ViewState private var confirmRemoveApp: Bool = false

    public init(coordinator: AppCoordinator, app: ManagedApp) {
        self.coordinator = coordinator
        self.app = app
    }

    private var appConnections: [LiveConnection] {
        coordinator.liveConnections
            .filter { $0.appID == app.id }
            .sorted { ($0.uploadBytes + $0.downloadBytes) > ($1.uploadBytes + $1.downloadBytes) }
    }

    private var badge: AppProtectionBadge {
        coordinator.badge(for: app)
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                headerCard
                outboundSummaryRow
                liveConnectionsSection
                trafficTrendSection
                topHostsSection
                extraPathsSection
            }
            .padding(16)
        }
        .task(id: "\(app.id)-\(detailRange.rawValue)") {
            metrics = await coordinator.loadAppDetailMetrics(appID: app.id, range: detailRange)
        }
        .onChange(of: coordinator.todayAppSummaries[app.id]) { _, _ in
            Task {
                metrics = await coordinator.loadAppDetailMetrics(appID: app.id, range: detailRange)
            }
        }
        .confirmationDialog(
            "确认将「\(app.name)」从围栏列表中移除？",
            isPresented: $confirmRemoveApp,
            titleVisibility: .visible
        ) {
            Button("移除应用", role: .destructive) {
                Task { await coordinator.removeApp(app) }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("移除后该应用将退出围栏规则并刷新系统 DNS 缓存，恢复默认网络。")
        }
    }

    // MARK: - Header

    private var headerCard: some View {
        HStack(spacing: 14) {
            AppIconView(bundlePath: app.bundlePath, size: 48)

            VStack(alignment: .leading, spacing: 3.5) {
                HStack(spacing: 8) {
                    Text(app.name)
                        .font(.system(size: 16.5, weight: .bold))
                    if app.isCLITool {
                        CLIToolTagPill()
                    }
                    AppBadgePill(badge: badge)
                }

                Text(app.bundleID)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)

                Text(app.bundlePath)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)

                if app.isCLITool {
                    let processNames = AppPathMatcher.processNamePrefixes(
                        bundlePath: app.bundlePath,
                        extraPaths: app.extraPaths,
                        appName: app.name
                    )
                    Text(
                        processNames.isEmpty
                            ? "匹配进程名：仅按路径匹配（脚本包装器已跳过通用解释器）"
                            : "匹配进程名：\(processNames.joined(separator: ", "))"
                    )
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                }
            }

            Spacer()

            VStack(alignment: .trailing, spacing: 9) {
                HStack(spacing: 7) {
                    Text(app.enabled ? "已加入围栏" : "围栏外")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(app.enabled ? Color.primary : Color.secondary)
                    Toggle("", isOn: Binding(
                        get: { app.enabled },
                        set: { value in Task { await coordinator.setAppEnabled(app, enabled: value) } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }

                Button(role: .destructive) {
                    confirmRemoveApp = true
                } label: {
                    Label("移除应用", systemImage: "trash")
                        .font(.system(size: 11.5))
                }
                .buttonStyle(.borderless)
            }
        }
        .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 16)
    }

    // MARK: - Current Outbound Summary

    private var outboundSummaryRow: some View {
        let offRouteCount = appConnections.filter(\.isOffRoute).count
        let expectedRoute: String = {
            if !coordinator.settings.masterEnabled || !app.enabled {
                return "默认网络（围栏外）"
            }
            if badge == .fencedBlocked {
                return "REJECT（围栏封闭）"
            }
            let wg = coordinator.settings.wgOutboundName
            return wg.isEmpty ? "未指定出站" : wg
        }()

        return HStack(spacing: 10) {
            AppleMetricTile(
                title: "当前目标出站",
                value: expectedRoute,
                accent: badge.badgeColor,
                compact: true
            )
            AppleMetricTile(
                title: "实时活跃连接",
                value: "\(appConnections.count) 条",
                accent: .accentColor,
                compact: true
            )
            AppleMetricTile(
                title: "偏离连接",
                value: "\(offRouteCount) 条",
                accent: offRouteCount > 0 ? .red : .green,
                compact: true
            )
            AppleMetricTile(
                title: "\(detailRange.rawValue)总流量",
                value: RouteFenceFormatters.bytes(metrics.summary.totalBytes),
                accent: .primary,
                compact: true
            )
        }
    }

    // MARK: - Live Connections Table

    private var liveConnectionsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("实时连接（\(appConnections.count)）")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                if !coordinator.health.coreReachable {
                    Text("Clash 离线 · 无实时连接快照")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if appConnections.isEmpty {
                Text("当前没有检测到该应用的活跃代理连接。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
            } else {
                VStack(spacing: 0) {
                    HStack {
                        Text("目标主机").frame(maxWidth: .infinity, alignment: .leading)
                        Text("协议").frame(width: 48, alignment: .leading)
                        Text("终端出站").frame(width: 120, alignment: .leading)
                        Text("命中规则").frame(width: 110, alignment: .leading)
                        Text("上传 / 下载").frame(width: 145, alignment: .trailing)
                    }
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.primary.opacity(0.025))

                    Divider()
                        .opacity(0.6)

                    let visibleConns = Array(appConnections.prefix(50))
                    ForEach(Array(visibleConns.enumerated()), id: \.element.id) { index, conn in
                        HStack {
                            HStack(spacing: 4) {
                                if conn.isOffRoute {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .font(.system(size: 10))
                                        .foregroundStyle(.red)
                                }
                                Text(conn.host.isEmpty ? conn.destinationIP : conn.host)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            Text(conn.network.uppercased())
                                .font(.system(size: 10.5, design: .monospaced))
                                .frame(width: 48, alignment: .leading)

                            Text(conn.terminalOutbound.isEmpty ? "—" : conn.terminalOutbound)
                                .font(.system(size: 11, weight: conn.isOffRoute ? .semibold : .regular, design: .monospaced))
                                .foregroundStyle(conn.isOffRoute ? Color.red : Color.primary)
                                .lineLimit(1)
                                .frame(width: 120, alignment: .leading)

                            Text(conn.rule.isEmpty ? "—" : conn.rule)
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .frame(width: 110, alignment: .leading)

                            Text("↑\(RouteFenceFormatters.bytes(conn.uploadBytes)) ↓\(RouteFenceFormatters.bytes(conn.downloadBytes))")
                                .font(.system(size: 10.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .frame(width: 145, alignment: .trailing)
                        }
                        .font(.system(size: 11.5))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6.5)
                        .background(conn.isOffRoute ? Color.red.opacity(0.08) : Color.clear)

                        if index < visibleConns.count - 1 {
                            Divider()
                                .opacity(0.45)
                                .padding(.leading, 12)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: AppleDesignTokens.cardCornerRadius, style: .continuous))
                .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 0)
            }
        }
    }

    // MARK: - Traffic Trend Chart

    private var trafficTrendSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("流量趋势")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                Picker("统计区间", selection: $detailRange) {
                    ForEach(StatsRange.allCases, id: \.self) { range in
                        Text(range.rawValue).tag(range)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .frame(width: 210)
            }

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 16) {
                    Text("上传：\(RouteFenceFormatters.bytes(metrics.summary.upBytes))")
                        .font(.system(size: 11.5, design: .monospaced))
                        .monospacedDigit()
                    Text("下载：\(RouteFenceFormatters.bytes(metrics.summary.downBytes))")
                        .font(.system(size: 11.5, design: .monospaced))
                        .monospacedDigit()
                    let viaWG = metrics.summary.viaWGUp + metrics.summary.viaWGDown
                    Text("走专线占比：\(RouteFenceFormatters.percentage(viaWG, of: metrics.summary.totalBytes))")
                        .font(.system(size: 11.5, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.green)
                    if metrics.summary.offRouteConn > 0 {
                        Text("历史偏离：\(metrics.summary.offRouteConn) 次")
                            .font(.system(size: 11.5, weight: .medium))
                            .monospacedDigit()
                            .foregroundStyle(.red)
                    }
                }

                if detailRange == .today {
                    if metrics.hourlyBuckets.isEmpty {
                        emptyChartPlaceholder
                    } else {
                        Chart(metrics.hourlyBuckets, id: \.hourTimestamp) { bucket in
                            BarMark(
                                x: .value("时间", RouteFenceFormatters.hourLabel(bucket.hourTimestamp)),
                                y: .value("下载", Double(bucket.downBytes) / 1024.0)
                            )
                            .foregroundStyle(by: .value("方向", "下载"))
                            .cornerRadius(4)

                            BarMark(
                                x: .value("时间", RouteFenceFormatters.hourLabel(bucket.hourTimestamp)),
                                y: .value("上传", Double(bucket.upBytes) / 1024.0)
                            )
                            .foregroundStyle(by: .value("方向", "上传"))
                            .cornerRadius(4)
                        }
                        .appleTrafficChartStyle()
                        .chartYAxisLabel("KiB")
                        .frame(height: 168)
                    }
                } else {
                    if metrics.dailyBuckets.isEmpty {
                        emptyChartPlaceholder
                    } else {
                        Chart(metrics.dailyBuckets, id: \.day) { bucket in
                            BarMark(
                                x: .value("日期", RouteFenceFormatters.shortDayLabel(bucket.day)),
                                y: .value("下载", Double(bucket.downBytes) / (1024.0 * 1024.0))
                            )
                            .foregroundStyle(by: .value("方向", "下载"))
                            .cornerRadius(4)

                            BarMark(
                                x: .value("日期", RouteFenceFormatters.shortDayLabel(bucket.day)),
                                y: .value("上传", Double(bucket.upBytes) / (1024.0 * 1024.0))
                            )
                            .foregroundStyle(by: .value("方向", "上传"))
                            .cornerRadius(4)
                        }
                        .appleTrafficChartStyle()
                        .chartYAxisLabel("MiB")
                        .frame(height: 168)
                    }
                }
            }
            .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
        }
    }

    private var emptyChartPlaceholder: some View {
        Text("所选时间范围内暂无该应用的流量记录。")
            .font(.caption)
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, minHeight: 80)
    }

    // MARK: - Top 10 Hosts

    private var topHostsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("目标主机 Top 10（\(detailRange.rawValue)）")
                .font(.system(size: 13.5, weight: .semibold))

            if metrics.topHosts.isEmpty {
                Text("暂无目标主机统计记录。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
            } else {
                VStack(spacing: 0) {
                    HStack {
                        Text("主机").frame(maxWidth: .infinity, alignment: .leading)
                        Text("上传").frame(width: 90, alignment: .trailing)
                        Text("下载").frame(width: 90, alignment: .trailing)
                        Text("总计").frame(width: 95, alignment: .trailing)
                    }
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.primary.opacity(0.025))

                    Divider()
                        .opacity(0.6)

                    ForEach(Array(metrics.topHosts.enumerated()), id: \.element.id) { index, host in
                        HStack {
                            Text(host.host)
                                .font(.system(size: 11.5, design: .monospaced))
                                .lineLimit(1)
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Text(RouteFenceFormatters.bytes(host.upBytes))
                                .font(.system(size: 11, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .frame(width: 90, alignment: .trailing)
                            Text(RouteFenceFormatters.bytes(host.downBytes))
                                .font(.system(size: 11, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .frame(width: 90, alignment: .trailing)
                            Text(RouteFenceFormatters.bytes(host.totalBytes))
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .frame(width: 95, alignment: .trailing)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6.5)
                        .appleHoverHighlight(cornerRadius: 0, hoverOpacity: 0.03)

                        if index < metrics.topHosts.count - 1 {
                            Divider()
                                .opacity(0.45)
                                .padding(.leading, 12)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: AppleDesignTokens.cardCornerRadius, style: .continuous))
                .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 0)
            }
        }
    }

    // MARK: - Extra Paths Editor

    private var extraPathsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("扩展关联路径（extraPaths）")
                .font(.system(size: 13.5, weight: .semibold))
            Text("若该应用会调用 `.app` 包外的 CLI、Helper 或辅助守护进程，可将其绝对路径添加到此处一并纳入围栏规则。")
                .font(.caption)
                .foregroundStyle(.secondary)

            VStack(alignment: .leading, spacing: 8) {
                if app.extraPaths.isEmpty {
                    Text("未配置扩展路径")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(app.extraPaths, id: \.self) { path in
                        HStack {
                            Text(path)
                                .font(.system(size: 11.5, design: .monospaced))
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .textSelection(.enabled)
                            Spacer()
                            Button(role: .destructive) {
                                let updated = app.extraPaths.filter { $0 != path }
                                Task { await coordinator.updateExtraPaths(appID: app.id, paths: updated) }
                            } label: {
                                Image(systemName: "minus.circle.fill")
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(.vertical, 2)
                    }
                }

                Divider()

                HStack(spacing: 8) {
                    TextField("/usr/local/bin/helper 或目录绝对路径", text: $newExtraPath)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))

                    Button("浏览…") {
                        pickExtraPath()
                    }

                    Button("添加") {
                        let trimmed = newExtraPath.trimmingCharacters(in: .whitespacesAndNewlines)
                        guard !trimmed.isEmpty else { return }
                        var updated = app.extraPaths
                        updated.append(trimmed)
                        newExtraPath = ""
                        Task { await coordinator.updateExtraPaths(appID: app.id, paths: updated) }
                    }
                    .disabled(newExtraPath.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
        }
    }

    private func pickExtraPath() {
        let panel = NSOpenPanel()
        panel.title = "选择扩展关联二进制或目录"
        panel.canChooseFiles = true
        panel.canChooseDirectories = true
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            newExtraPath = url.path
        }
    }
}
