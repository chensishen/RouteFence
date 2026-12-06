import Charts
import RouteGuardCore
import SwiftUI

public struct StatsView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @ViewState private var confirmClearStats: Bool = false

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            headerBar
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    summaryCards
                    trendChartCard
                    perAppBreakdownCard
                }
                .padding(16)
            }
        }
        .task {
            await coordinator.refreshStats(for: coordinator.selectedStatsRange)
        }
        .confirmationDialog(
            "确认清空全部历史流量统计？",
            isPresented: $confirmClearStats,
            titleVisibility: .visible
        ) {
            Button("清空统计", role: .destructive) {
                Task { await coordinator.clearTrafficStats() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("该操作将删除本机数据库中所有小时桶、按天归档与主机访问统计记录，且无法恢复。")
        }
    }

    // MARK: - Header Bar

    private var headerBar: some View {
        HStack(spacing: 12) {
            VStack(alignment: .leading, spacing: 2) {
                Text("流量统计")
                    .font(.system(size: 16, weight: .bold))
                Text("纯本机 SQLite 持久化统计 · 小时桶保留 90 天并自动按天压缩")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Picker("统计区间", selection: Binding(
                get: { coordinator.selectedStatsRange },
                set: { newRange in
                    Task { await coordinator.refreshStats(for: newRange) }
                }
            )) {
                ForEach(StatsRange.allCases, id: \.self) { range in
                    Text(range.rawValue).tag(range)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(width: 220)

            Button {
                Task { await coordinator.refreshStats(for: coordinator.selectedStatsRange) }
            } label: {
                Label("刷新", systemImage: "arrow.clockwise")
            }

            Button(role: .destructive) {
                confirmClearStats = true
            } label: {
                Label("一键清空统计", systemImage: "trash")
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 12)
    }

    // MARK: - Summary Cards

    private var summaryCards: some View {
        let s = coordinator.globalStatsSummary
        let wgTotal = s.viaWGUp + s.viaWGDown
        let wgPercent = RouteFenceFormatters.percentage(wgTotal, of: s.totalBytes)

        return HStack(spacing: 12) {
            statCard(title: "总流量", value: RouteFenceFormatters.bytes(s.totalBytes), subtitle: "连接 \(s.connCount) 次", accent: .primary)
            statCard(title: "上传", value: RouteFenceFormatters.bytes(s.upBytes), subtitle: "专线 ↑ \(RouteFenceFormatters.bytes(s.viaWGUp))", accent: .blue)
            statCard(title: "下载", value: RouteFenceFormatters.bytes(s.downBytes), subtitle: "专线 ↓ \(RouteFenceFormatters.bytes(s.viaWGDown))", accent: .teal)
            statCard(title: "走专线占比", value: wgPercent, subtitle: RouteFenceFormatters.bytes(wgTotal), accent: .green)
            statCard(title: "偏离连接数", value: "\(s.offRouteConn)", subtitle: s.offRouteConn == 0 ? "全部合规" : "请前往验证页排查", accent: s.offRouteConn == 0 ? .green : .red)
        }
    }

    private func statCard(title: String, value: String, subtitle: String, accent: Color) -> some View {
        VStack(alignment: .leading, spacing: 5) {
            Text(title)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
            Text(value)
                .font(.system(size: 18, weight: .bold, design: .monospaced))
                .foregroundStyle(accent)
                .lineLimit(1)
            Text(subtitle)
                .font(.system(size: 10.5))
                .foregroundStyle(.secondary)
                .lineLimit(1)
        }
        .padding(12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.15), lineWidth: 1))
    }

    // MARK: - Trend Chart

    private var trendChartCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("全应用流量趋势（\(coordinator.selectedStatsRange.rawValue)）")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                Text(coordinator.selectedStatsRange == .today ? "按小时聚合（KiB）" : "按天聚合（MiB）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if coordinator.selectedStatsRange == .today {
                if coordinator.statsHourlyBuckets.isEmpty {
                    emptyChartView
                } else {
                    Chart(coordinator.statsHourlyBuckets, id: \.hourTimestamp) { bucket in
                        BarMark(
                            x: .value("小时", RouteFenceFormatters.hourLabel(bucket.hourTimestamp)),
                            y: .value("下载", Double(bucket.downBytes) / 1024.0)
                        )
                        .foregroundStyle(by: .value("方向", "下载"))

                        BarMark(
                            x: .value("小时", RouteFenceFormatters.hourLabel(bucket.hourTimestamp)),
                            y: .value("上传", Double(bucket.upBytes) / 1024.0)
                        )
                        .foregroundStyle(by: .value("方向", "上传"))
                    }
                    .chartYAxisLabel("KiB")
                    .frame(height: 210)
                }
            } else {
                if coordinator.statsDailyBuckets.isEmpty {
                    emptyChartView
                } else {
                    Chart(coordinator.statsDailyBuckets, id: \.day) { bucket in
                        BarMark(
                            x: .value("日期", RouteFenceFormatters.shortDayLabel(bucket.day)),
                            y: .value("下载", Double(bucket.downBytes) / (1024.0 * 1024.0))
                        )
                        .foregroundStyle(by: .value("方向", "下载"))

                        BarMark(
                            x: .value("日期", RouteFenceFormatters.shortDayLabel(bucket.day)),
                            y: .value("上传", Double(bucket.upBytes) / (1024.0 * 1024.0))
                        )
                        .foregroundStyle(by: .value("方向", "上传"))
                    }
                    .chartYAxisLabel("MiB")
                    .frame(height: 210)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
        .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.15), lineWidth: 1))
    }

    private var emptyChartView: some View {
        VStack(spacing: 6) {
            Image(systemName: "chart.bar")
                .font(.system(size: 24))
                .foregroundStyle(.secondary)
            Text("所选时间范围内暂无流量统计数据")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, minHeight: 140)
    }

    // MARK: - Per-App Breakdown Table

    private var perAppBreakdownCard: some View {
        let sortedApps = coordinator.apps.sorted { lhs, rhs in
            let lTotal = coordinator.perAppStatsSummaries[lhs.id]?.totalBytes ?? 0
            let rTotal = coordinator.perAppStatsSummaries[rhs.id]?.totalBytes ?? 0
            if lTotal != rTotal { return lTotal > rTotal }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }

        return VStack(alignment: .leading, spacing: 8) {
            Text("分应用流量明细（\(coordinator.selectedStatsRange.rawValue)）")
                .font(.system(size: 13.5, weight: .semibold))

            if sortedApps.isEmpty {
                Text("尚未添加任何应用。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(14)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
            } else {
                VStack(spacing: 0) {
                    HStack {
                        Text("应用").frame(maxWidth: .infinity, alignment: .leading)
                        Text("状态").frame(width: 96, alignment: .leading)
                        Text("上传").frame(width: 85, alignment: .trailing)
                        Text("下载").frame(width: 85, alignment: .trailing)
                        Text("总流量").frame(width: 90, alignment: .trailing)
                        Text("走专线").frame(width: 72, alignment: .trailing)
                        Text("偏离").frame(width: 55, alignment: .trailing)
                    }
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)

                    Divider()

                    ForEach(sortedApps) { app in
                        let summary = coordinator.perAppStatsSummaries[app.id] ?? TrafficSummary(appID: app.id)
                        let wgTotal = summary.viaWGUp + summary.viaWGDown
                        HStack {
                            HStack(spacing: 8) {
                                AppIconView(bundlePath: app.bundlePath, size: 22)
                                Text(app.name)
                                    .font(.system(size: 12, weight: .medium))
                                    .lineLimit(1)
                            }
                            .frame(maxWidth: .infinity, alignment: .leading)

                            AppBadgePill(badge: coordinator.badge(for: app), compact: true)
                                .frame(width: 96, alignment: .leading)

                            Text(RouteFenceFormatters.bytes(summary.upBytes))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 85, alignment: .trailing)

                            Text(RouteFenceFormatters.bytes(summary.downBytes))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .frame(width: 85, alignment: .trailing)

                            Text(RouteFenceFormatters.bytes(summary.totalBytes))
                                .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                .frame(width: 90, alignment: .trailing)

                            Text(RouteFenceFormatters.percentage(wgTotal, of: summary.totalBytes))
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(.green)
                                .frame(width: 72, alignment: .trailing)

                            Text("\(summary.offRouteConn)")
                                .font(.system(size: 11, weight: summary.offRouteConn > 0 ? .bold : .regular, design: .monospaced))
                                .foregroundStyle(summary.offRouteConn > 0 ? Color.red : Color.secondary)
                                .frame(width: 55, alignment: .trailing)
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 7)

                        Divider()
                    }
                }
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 10))
                .overlay(RoundedRectangle(cornerRadius: 10).strokeBorder(Color.secondary.opacity(0.15), lineWidth: 1))
            }
        }
    }
}
