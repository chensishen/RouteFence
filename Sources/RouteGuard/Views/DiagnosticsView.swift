import RouteGuardCore
import SwiftUI

public struct DiagnosticsView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @ViewState private var confirmClearAlerts: Bool = false

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            actionToolbar
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    healthChecklistSection
                    egressProbeCard
                    bypassFindingsSection
                    historicalAlertsSection
                }
                .padding(16)
            }
        }
        .task {
            await coordinator.refreshAlerts()
        }
        .confirmationDialog(
            "确认清空全部历史告警记录？",
            isPresented: $confirmClearAlerts,
            titleVisibility: .visible
        ) {
            Button("清空告警", role: .destructive) {
                Task { await coordinator.clearAlerts() }
            }
            Button("取消", role: .cancel) {}
        }
    }

    // MARK: - Action Bar

    private var actionToolbar: some View {
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 2) {
                Text("验证与告警")
                    .font(.system(size: 16, weight: .bold))
                Text("围栏链路健康巡检、出口 IP 探针、物理网卡旁路巡检与历史告警")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }

            Spacer()

            Button {
                Task { _ = await coordinator.applyOneClickRepair() }
            } label: {
                if coordinator.isPatchingConfig {
                    ProgressView().controlSize(.small)
                } else {
                    Label("一键修复规则", systemImage: "wrench.and.screwdriver")
                }
            }
            .buttonStyle(.borderedProminent)
            .disabled(coordinator.isPatchingConfig)

            Button {
                Task { await coordinator.runEgressProbe() }
            } label: {
                if coordinator.isProbingEgress {
                    ProgressView().controlSize(.small)
                } else {
                    Label("运行出口 IP 探针", systemImage: "globe.americas")
                }
            }
            .disabled(coordinator.isProbingEgress)

            Button {
                Task { await coordinator.runBypassScanNow() }
            } label: {
                if coordinator.isScanningBypass {
                    ProgressView().controlSize(.small)
                } else {
                    Label("立即旁路巡检", systemImage: "magnifyingglass.circle")
                }
            }
            .disabled(coordinator.isScanningBypass)

            Button(role: .destructive) {
                confirmClearAlerts = true
            } label: {
                Label("清空告警", systemImage: "trash")
            }
        }
        .padding(.horizontal, 18)
        .padding(.vertical, 13)
        .background(.bar)
    }

    // MARK: - Health Checklist (8 Core Checks)

    private var healthChecklistSection: some View {
        let h = coordinator.health
        let tunSummary: String = {
            if h.coreReachable && !h.tunConfigEnabled {
                return "当前客户端已关闭 TUN 模式（tun.enable=false）"
            }
            if h.tunInterfaceActive {
                let names = coordinator.liveVPN.tunInterfaces.map(\.name).joined(separator: ", ")
                let addrs = h.tunAddresses.joined(separator: ", ")
                return "活跃（\(names.isEmpty ? "utun" : names)\(addrs.isEmpty ? "" : " · \(addrs)")）"
            }
            return h.tunConfigEnabled ? "配置显示开启但系统无活跃 utun 网卡" : "未检测到活跃 VPN utun"
        }()

        let delaySummary: String = {
            if let ms = h.outboundDelayMs {
                return "\(h.outboundSafety.summary) · 延迟 \(ms) ms"
            }
            if let err = h.outboundDelayError, !err.isEmpty {
                return "\(h.outboundSafety.summary)（测速超时：\(err)）"
            }
            return h.outboundSafety.summary
        }()

        let guardianCheckOK: Bool = {
            if coordinator.settings.onCoreDown == .disconnectOnly { return false }
            return coordinator.guardianInstallState == .installedUpToDate && coordinator.guardianStatus != nil
        }()

        let guardianDetail: String = {
            if coordinator.settings.onCoreDown == .disconnectOnly {
                return "当前策略为「仅断开连接（保护较弱）」，建议切回「守护断网保护（推荐）」"
            }
            switch coordinator.guardianInstallState {
            case .notInstalled:
                return "未授权安装（关 VPN 时将无法执行围栏断网兜底）"
            case .updateRequired:
                return "守护二进制需要更新授权"
            case .bundledHelperMissing:
                return "应用包内未找到 RouteGuardDaemon（请使用 build-app.sh 构建）"
            case .installedUpToDate:
                if let gs = coordinator.guardianStatus {
                    return "\(gs.state.displayName) · PID \(gs.daemonPID) · TUN:\(gs.tunActive ? "开" : "关") · 覆盖路由:\(gs.routesInstalled ? "已安装" : "未安装")"
                }
                return "已安装但 IPC 暂未连通"
            }
        }()

        return VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 8) {
                Text("围栏链路健康巡检")
                    .font(.system(size: 13.5, weight: .semibold))

                Text("客户端：\(coordinator.settings.accessMode.shortDisplayName)")
                    .font(.system(size: 10.5, weight: .medium))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.accentColor.opacity(0.12), in: Capsule())
                    .foregroundStyle(Color.accentColor)

                Text(coordinator.settings.autoFollowActiveNode ? "节点策略：智能跟随" : "节点策略：严格锁定")
                    .font(.system(size: 10.5, weight: .medium))
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Color.secondary.opacity(0.12), in: Capsule())
                    .foregroundStyle(.secondary)

                if coordinator.isTransitionBlocking {
                    Text("切换屏障：封闭保护中")
                        .font(.system(size: 10.5, weight: .semibold))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2)
                        .background(Color.purple.opacity(0.15), in: Capsule())
                        .foregroundStyle(.purple)
                }

                Spacer()
                Text("上次探测：\(RouteFenceFormatters.shortDateTime(h.checkedAt))")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                checklistItem(
                    title: "Clash 内核可达（\(coordinator.settings.accessMode.shortDisplayName)）",
                    ok: h.coreReachable,
                    detail: h.coreReachable ? "控制口正常响应（\(coordinator.settings.clashAPIURL)）" : "连续失败 \(coordinator.liveVPN.consecutiveCoreFailures) 次"
                )
                checklistItem(
                    title: "真实 utun 活跃",
                    ok: h.isEffectiveTUNActive,
                    detail: tunSummary
                )
                checklistItem(
                    title: "Rule 分流模式",
                    ok: h.isRuleMode,
                    detail: h.mode.isEmpty ? "未知模式（需为 rule）" : "当前模式：\(h.mode)"
                )
                checklistItem(
                    title: "双规则集置顶顺序",
                    ok: h.rulesValid,
                    detail: h.rulesValid ? "managed-apps-block 严格位于 managed-apps 之前且置顶有效" : (h.ruleValidationIssues.first ?? "置顶规则缺失或顺序异常")
                )
                checklistItem(
                    title: "独立代理叶子出站合规",
                    ok: h.outboundSafety.isValid && !coordinator.isSmartNodeUnsafeSelection,
                    detail: coordinator.isSmartNodeUnsafeSelection
                        ? (coordinator.smartNodeUnsafeReason ?? "Clash 当前切至内建非代理节点，已自动封闭")
                        : delaySummary,
                    accentOverride: coordinator.isSmartNodeUnsafeSelection ? .purple : nil
                )
                checklistItem(
                    title: "IPv6 关闭（防直连泄漏）",
                    ok: h.coreReachable && !h.ipv6Enabled && !h.dnsIPv6Enabled,
                    detail: h.coreReachable ? ((h.ipv6Enabled || h.dnsIPv6Enabled) ? "检测到 Clash 或 DNS 启用了 IPv6" : "Clash 与 DNS 均已关闭 IPv6") : "等待内核连接"
                )
                checklistItem(
                    title: "DNS respect-rules",
                    ok: h.coreReachable && h.dnsRespectRules,
                    detail: h.coreReachable ? (h.dnsRespectRules ? "已开启 dns.respect-rules: true" : "未开启 respect-rules，存在 DNS 泄漏风险") : "等待内核连接"
                )
                checklistItem(
                    title: "内置围栏守护状态",
                    ok: guardianCheckOK,
                    detail: guardianDetail,
                    accentOverride: coordinator.guardianStatus?.state == .blocking ? .purple : nil
                )
            }
        }
    }

    private func checklistItem(title: String, ok: Bool, detail: String, accentOverride: Color? = nil) -> some View {
        let color = accentOverride ?? (ok ? Color.green : Color.orange)
        return HStack(alignment: .top, spacing: 10) {
            Image(systemName: ok ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                .font(.system(size: 15))
                .foregroundStyle(color)
                .frame(width: 24, height: 24)
                .background(color.opacity(0.12), in: RoundedRectangle(cornerRadius: 6, style: .continuous))

            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.system(size: 12.5, weight: .semibold))
                Text(detail)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer(minLength: 0)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .appleCard(
            cornerRadius: AppleDesignTokens.cardCornerRadius,
            padding: 12,
            borderColor: color.opacity(0.24)
        )
    }

    // MARK: - Egress IP Probe Card

    private var egressProbeCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("出口 IP 探针（EgressProbe）")
                .font(.system(size: 13.5, weight: .semibold))

            HStack(spacing: 14) {
                if let result = coordinator.lastProbeResult {
                    let isMatch = result.ip != nil && result.matchesExpected
                    let statusColor = isMatch ? Color.green : Color.red
                    Image(systemName: isMatch ? "checkmark.seal.fill" : "xmark.octagon.fill")
                        .font(.system(size: 24))
                        .foregroundStyle(statusColor)
                        .frame(width: 48, height: 48)
                        .background(statusColor.opacity(0.12), in: RoundedRectangle(cornerRadius: 11, style: .continuous))

                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 8) {
                            Text("探测出口 IP：\(result.ip ?? "探测失败")")
                                .font(.system(size: 13.5, weight: .semibold, design: .monospaced))
                                .monospacedDigit()

                            Text(isMatch ? "符合预期" : "不符或失败")
                                .font(.system(size: 10.5, weight: .semibold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(statusColor.opacity(0.14), in: Capsule())
                                .foregroundStyle(statusColor)
                        }

                        HStack(spacing: 14) {
                            Text("预期 IP：\(coordinator.settings.expectedEgressIP.isEmpty ? "未填写（仅探测）" : coordinator.settings.expectedEgressIP)")
                            Text("延迟：\(result.latencyMs) ms")
                                .monospacedDigit()
                            if !result.endpoint.isEmpty {
                                Text("端点：\(result.endpoint)")
                            }
                            Text("时间：\(RouteFenceFormatters.shortDateTime(result.checkedAt))")
                                .monospacedDigit()
                        }
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)

                        if let err = result.error, !err.isEmpty {
                            Text("错误信息：\(err)")
                                .font(.system(size: 11))
                                .foregroundStyle(.red)
                        }
                    }
                } else {
                    RouteFenceIconView(
                        asset: .egressProbe,
                        fallbackSystemName: "network.badge.shield.half.filled",
                        size: 40,
                        tint: .secondary
                    )
                    .frame(width: 52, height: 52)
                    .background(Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 12, style: .continuous)
                            .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
                    )

                    VStack(alignment: .leading, spacing: 3) {
                        Text("尚未运行出口 IP 探针")
                            .font(.system(size: 13, weight: .semibold))
                        Text("EgressProbe 路径常驻 managed-apps 规则集，点击右上角「运行出口 IP 探针」即可验证当前专属代理线路的真实公网出口 IP。")
                            .font(.system(size: 11.5))
                            .foregroundStyle(.secondary)
                    }
                }

                Spacer()
            }
            .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 15)
        }
    }

    // MARK: - Bypass Direct-Connection Findings

    private var bypassFindingsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Text("物理网卡旁路直连巡检（\(coordinator.bypassFindings.count)）")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                if let scannedAt = coordinator.lastBypassScanAt {
                    Text("上次巡检：\(RouteFenceFormatters.shortDateTime(scannedAt))（每 20 秒自动巡检）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            if coordinator.bypassFindings.isEmpty {
                HStack(spacing: 9) {
                    Image(systemName: "checkmark.shield.fill")
                        .foregroundStyle(.green)
                    Text("未发现围栏内应用直接绑定物理网卡的疑似旁路外连。")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 13)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(coordinator.bypassFindings.enumerated()), id: \.element.id) { index, finding in
                        HStack(spacing: 10) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .foregroundStyle(.orange)

                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(finding.appName)
                                        .font(.system(size: 12, weight: .semibold))
                                    Text("PID \(finding.pid) · \(finding.processName)")
                                        .font(.system(size: 11, design: .monospaced))
                                        .monospacedDigit()
                                        .foregroundStyle(.secondary)
                                    Text(finding.protocolName)
                                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 1.5)
                                        .background(Color.orange.opacity(0.15), in: Capsule())
                                        .foregroundStyle(.orange)
                                }
                                Text("\(finding.localAddress)  →  \(finding.remoteAddress)")
                                    .font(.system(size: 11, design: .monospaced))
                                    .foregroundStyle(.primary)
                                    .textSelection(.enabled)
                            }

                            Spacer()

                            Text(RouteFenceFormatters.shortDateTime(finding.detectedAt))
                                .font(.system(size: 10.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 9)
                        .background(Color.orange.opacity(0.055))

                        if index < coordinator.bypassFindings.count - 1 {
                            Divider()
                                .opacity(0.5)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: AppleDesignTokens.cardCornerRadius, style: .continuous))
                .appleCard(
                    cornerRadius: AppleDesignTokens.cardCornerRadius,
                    padding: 0,
                    borderColor: Color.orange.opacity(0.28)
                )
            }
        }
    }

    // MARK: - Historical Alerts

    private var historicalAlertsSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("历史告警（\(coordinator.alerts.count)）")
                .font(.system(size: 13.5, weight: .semibold))

            if coordinator.alerts.isEmpty {
                Text("暂无历史告警记录。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 13)
            } else {
                LazyVStack(spacing: 0) {
                    ForEach(Array(coordinator.alerts.enumerated()), id: \.element.id) { index, alert in
                        HStack(alignment: .top, spacing: 10) {
                            Text(alert.type.displayName)
                                .font(.system(size: 10.5, weight: .semibold))
                                .padding(.horizontal, 7)
                                .padding(.vertical, 2)
                                .background(alertColor(for: alert.type).opacity(0.15), in: Capsule())
                                .foregroundStyle(alertColor(for: alert.type))
                                .frame(width: 112, alignment: .leading)

                            Text(alert.detail)
                                .font(.system(size: 11.5))
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .textSelection(.enabled)

                            Text(RouteFenceFormatters.shortDateTime(alert.timestamp))
                                .font(.system(size: 10.5, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(.secondary)
                                .frame(width: 115, alignment: .trailing)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .appleHoverHighlight(cornerRadius: 0, hoverOpacity: 0.03)

                        if index < coordinator.alerts.count - 1 {
                            Divider()
                                .opacity(0.45)
                                .padding(.leading, 14)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: AppleDesignTokens.cardCornerRadius, style: .continuous))
                .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 0)
            }
        }
    }

    private func alertColor(for type: AlertType) -> Color {
        switch type {
        case .offRoute, .outboundFallback, .egressMismatch:
            return .red
        case .coreDown, .ruleMissing, .tunOff:
            return .purple
        case .bypassSuspected, .ipv6Enabled, .dnsLeakRisk:
            return .orange
        }
    }
}
