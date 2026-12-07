import RouteGuardCore
import SwiftUI

public struct OnboardingWizardView: View {
    @ObservedObject public var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss

    @ViewState private var currentStep: Int = 1
    @ViewState private var apiURLInput: String = ""
    @ViewState private var wgOutboundInput: String = ""
    @ViewState private var expectedIPInput: String = ""
    @ViewState private var patchSucceeded: Bool = false

    private let totalSteps = 4

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            wizardHeader
            Divider()

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    switch currentStep {
                    case 1:
                        step1DiscoverClient
                    case 2:
                        step2SelectWireGuardOutbound
                    case 3:
                        step3PatchAndVerify
                    default:
                        step4AuthorizeGuardian
                    }
                }
                .padding(20)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)

            Divider()
            wizardFooter
        }
        .frame(width: 680, height: 560)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            apiURLInput = coordinator.settings.clashAPIURL
            wgOutboundInput = coordinator.settings.wgOutboundName
            expectedIPInput = coordinator.settings.expectedEgressIP
            Task {
                await coordinator.refreshProxies(silent: true)
            }
        }
    }

    // MARK: - Header & Stepper

    private var wizardHeader: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 12) {
                RouteFenceIconView(
                    asset: .brand,
                    fallbackSystemName: "shield.lefthalf.filled",
                    size: 28,
                    tint: Color.accentColor
                )
                .frame(width: 42, height: 42)
                .background(Color.accentColor.opacity(0.11), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(Color.accentColor.opacity(0.20), lineWidth: 0.5)
                )

                VStack(alignment: .leading, spacing: 2) {
                    Text("欢迎使用 RouteFence（线路围栏）")
                        .font(.system(size: 16.5, weight: .bold))
                    Text("四步完成专属代理围栏线路配置")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("步骤 \(currentStep) / \(totalSteps)")
                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Color.primary.opacity(0.05), in: Capsule())
            }

            HStack(spacing: 8) {
                stepIndicator(1, title: "探测客户端")
                stepIndicator(2, title: "专属出站")
                stepIndicator(3, title: "修补与验证")
                stepIndicator(4, title: "围栏守护")
            }
        }
        .padding(18)
        .background(.ultraThinMaterial)
    }

    private func stepIndicator(_ index: Int, title: String) -> some View {
        let isActive = index == currentStep
        let isDone = index < currentStep
        return HStack(spacing: 5) {
            Image(systemName: isDone ? "checkmark.circle.fill" : "\(index).circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(isDone ? .green : (isActive ? Color.accentColor : .secondary))
            Text(title)
                .font(.system(size: 11.5, weight: isActive ? .semibold : .regular))
                .foregroundStyle(isActive ? Color.primary : Color.secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5.5)
        .frame(maxWidth: .infinity)
        .background(
            RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                .fill(isActive ? Color.accentColor.opacity(0.14) : Color.primary.opacity(0.04))
        )
        .overlay(
            RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                .strokeBorder(isActive ? Color.accentColor.opacity(0.28) : AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
        )
    }

    // MARK: - Step 1: Discover Clash Client

    private var step1DiscoverClient: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("第一步：自动探测本机 Clash 客户端")
                .font(.system(size: 15, weight: .semibold))

            Text("RouteFence 通过本机控制口接入 FlClash 或 Clash Verge Rev（含 Service Mode Unix Socket），实时读取密钥而不触发系统钥匙串弹窗。")
                .font(.callout)
                .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                Button {
                    Task {
                        await coordinator.runAutoDiscovery(preferredMode: nil)
                        apiURLInput = coordinator.settings.clashAPIURL
                    }
                } label: {
                    Label("自动探测 FlClash / Clash Verge Rev", systemImage: "sparkle.magnifyingglass")
                }
                .buttonStyle(.borderedProminent)

                if coordinator.health.coreReachable {
                    Label("控制口已连通", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.callout)
                } else {
                    Label("暂未连通（请确保客户端已启动）", systemImage: "exclamationmark.circle")
                        .foregroundStyle(.orange)
                        .font(.callout)
                }
            }

            if !coordinator.discoveryResults.isEmpty {
                VStack(alignment: .leading, spacing: 6) {
                    Text("检测到的客户端配置：")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)

                    ForEach(coordinator.discoveryResults, id: \.apiURL) { result in
                        let isSelected = coordinator.settings.accessMode == result.accessMode && coordinator.settings.clashAPIURL == result.apiURL
                        Button {
                            Task {
                                await coordinator.runAutoDiscovery(preferredMode: result.accessMode)
                                apiURLInput = coordinator.settings.clashAPIURL
                            }
                        } label: {
                            HStack {
                                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                                    .foregroundStyle(isSelected ? Color.accentColor : .secondary)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(result.accessMode.displayName + (result.isServiceMode ? "（Service Mode）" : ""))
                                        .font(.system(size: 12.5, weight: .semibold))
                                    Text(result.apiURL)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(.secondary)
                                }
                                Spacer()
                            }
                            .padding(11)
                            .background(
                                Color(nsColor: .controlBackgroundColor),
                                in: RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                                    .strokeBorder(isSelected ? Color.accentColor : AppleDesignTokens.hairlineBorder, lineWidth: isSelected ? 1 : 0.5)
                            )
                            .appleHoverHighlight(cornerRadius: AppleDesignTokens.innerCornerRadius, hoverOpacity: isSelected ? 0 : 0.035)
                        }
                        .buttonStyle(.plain)
                    }
                }
            }

            VStack(alignment: .leading, spacing: 6) {
                Text("手动指定控制接口地址（仅允许 loopback 或本地 Unix Socket）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                HStack(spacing: 8) {
                    TextField("http://127.0.0.1:9090", text: $apiURLInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))
                    Button("应用并测试") {
                        let trimmed = apiURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        Task {
                            await coordinator.updateSettings { $0.clashAPIURL = trimmed }
                            await coordinator.refreshProxies(silent: false)
                        }
                    }
                }
            }
        }
    }

    // MARK: - Step 2: Select WireGuard Leaf Outbound & Expected Egress IP

    private var step2SelectWireGuardOutbound: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("第二步：选择专属代理叶子出站")
                .font(.system(size: 15, weight: .semibold))

            Text("围栏内应用将全部绑定到这一条不可回退的独立代理叶子出站（支持 WireGuard / VLESS / VMess / Shadowsocks / Trojan / Hysteria2 等任意代理协议）。策略组（Selector / Fallback / URLTest 等）与 DIRECT / REJECT 等内建节点已标红禁止选择。")
                .font(.callout)
                .foregroundStyle(.secondary)

            WireGuardOutboundPickerSection(
                outboundName: $wgOutboundInput,
                proxies: coordinator.availableProxies,
                proxiesMap: coordinator.proxiesMap,
                isRefreshing: coordinator.isRefreshingProxies,
                onRefresh: {
                    Task { await coordinator.refreshProxies(silent: false) }
                },
                onSelectValid: { validName in
                    Task {
                        await coordinator.updateSettings {
                            $0.wgOutboundName = validName
                            $0.outboundByClient[$0.accessMode.rawValue] = validName
                        }
                    }
                }
            )

            VStack(alignment: .leading, spacing: 6) {
                Text("预期出口 IP（可选，用于第 3 步探针核验）")
                    .font(.system(size: 12, weight: .medium))
                TextField("填写您的专属代理出口公网 IP，例如 198.51.100.42", text: $expectedIPInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12, design: .monospaced))
            }
        }
    }

    // MARK: - Step 3: One-Click Patch & Egress Probe Verification

    private var step3PatchAndVerify: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("第三步：一键修补围栏规则并验证出口 IP")
                .font(.system(size: 15, weight: .semibold))

            Text("将自动备份原始配置（仅首次保留 `.routeguard.bak`），置顶写入 `managed-apps-block → REJECT` 与 `managed-apps → \(coordinator.settings.wgOutboundName.isEmpty ? "<WG 出站>" : coordinator.settings.wgOutboundName)`，关闭 IPv6 并启用 `dns.respect-rules: true`。")
                .font(.callout)
                .foregroundStyle(.secondary)

            HStack(spacing: 12) {
                Button {
                    Task {
                        let ok = await coordinator.applyOneClickRepair()
                        patchSucceeded = ok
                    }
                } label: {
                    if coordinator.isPatchingConfig {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("一键修补并重载 Clash 配置", systemImage: "wrench.and.screwdriver")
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
            }

            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: (coordinator.health.rulesValid || patchSucceeded) ? "checkmark.circle.fill" : "circle")
                        .foregroundStyle((coordinator.health.rulesValid || patchSucceeded) ? .green : .secondary)
                    Text(coordinator.health.rulesValid ? "置顶双规则集校验通过" : "等待修补或确认置顶规则生效")
                        .font(.system(size: 12.5))
                }

                HStack(spacing: 8) {
                    Image(systemName: coordinator.health.tunInterfaceActive ? "checkmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(coordinator.health.tunInterfaceActive ? .green : .orange)
                    Text(coordinator.health.tunInterfaceActive ? "已检测到活跃 VPN TUN 网卡" : "当前未检测到活跃 VPN TUN（请在 Clash 中开启 TUN 模式）")
                        .font(.system(size: 12.5))
                }

                if let probe = coordinator.lastProbeResult {
                    let ok = probe.ip != nil && probe.matchesExpected
                    HStack(spacing: 8) {
                        Image(systemName: ok ? "checkmark.seal.fill" : "xmark.octagon.fill")
                            .foregroundStyle(ok ? .green : .red)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("出口探针结果：\(probe.ip ?? "探测失败")（\(probe.latencyMs) ms）")
                                .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                            if let err = probe.error, !err.isEmpty {
                                Text(err)
                                    .font(.caption)
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .appleCard(cornerRadius: AppleDesignTokens.innerCornerRadius, padding: 14)
        }
    }

    // MARK: - Step 4: Built-in Guardian (Optional One-Time Authorization)

    private var step4AuthorizeGuardian: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .top, spacing: 12) {
                RouteFenceIconView(
                    asset: .guardian,
                    fallbackSystemName: "lock.shield.fill",
                    size: 36,
                    tint: .accentColor
                )
                .frame(width: 48, height: 48)
                .background(Color.accentColor.opacity(0.11), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 11, style: .continuous)
                        .strokeBorder(Color.accentColor.opacity(0.20), lineWidth: 0.5)
                )

                VStack(alignment: .leading, spacing: 4) {
                    Text("第四步：启用内置围栏守护（可选，推荐）")
                        .font(.system(size: 15, weight: .semibold))

                    Text("内置围栏守护（RouteGuardDaemon）仅在关闭 VPN、未启动 VPN 或置顶规则异常时接管拆分路由，对围栏内应用执行无感断网（窗口不卡顿、不冻结、不强退），围栏外应用与 Clash 正常本地联网。")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }

            VStack(alignment: .leading, spacing: 7) {
                Label("无后台常驻 LaunchDaemon，随 RouteFence 主应用启停，Cmd+Q 自动卸载全部覆盖路由。", systemImage: "checkmark.shield")
                Label("仅需一次管理员授权，之后可随时在「设置」中一键撤销并清理全部特权文件。", systemImage: "key")
                Label("您也可以先跳过此步，基础分流、流量统计与出口探针无需任何管理员授权即可使用。", systemImage: "hand.thumbsup")
            }
            .font(.system(size: 12))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .appleCard(cornerRadius: AppleDesignTokens.innerCornerRadius, padding: 14)

            HStack(spacing: 12) {
                if coordinator.guardianInstallState == .installedUpToDate {
                    Label("内置围栏守护已就绪（\(coordinator.guardianStatus?.state.displayName ?? "已授权")）", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                        .font(.callout.weight(.semibold))
                } else {
                    Button {
                        Task { await coordinator.authorizeGuardian() }
                    } label: {
                        if coordinator.isAuthorizingGuardian {
                            ProgressView().controlSize(.small)
                        } else {
                            Label("启用内置断网保护（一次性授权）", systemImage: "lock.shield")
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(coordinator.isAuthorizingGuardian)
                }
            }
        }
    }

    // MARK: - Footer Navigation

    private var wizardFooter: some View {
        HStack {
            Button("稍后配置") {
                Task {
                    await coordinator.completeOnboarding()
                    dismiss()
                }
            }
            .buttonStyle(.borderless)

            Spacer()

            if currentStep > 1 {
                Button("上一步") {
                    currentStep -= 1
                }
            }

            if currentStep < totalSteps {
                Button("下一步") {
                    advanceStep()
                }
                .buttonStyle(.borderedProminent)
            } else {
                Button("完成配置") {
                    Task {
                        await coordinator.completeOnboarding()
                        dismiss()
                    }
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(16)
    }

    private func advanceStep() {
        if currentStep == 2 {
            let trimmedOutbound = wgOutboundInput.trimmingCharacters(in: .whitespacesAndNewlines)
            let trimmedIP = expectedIPInput.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedOutbound.isEmpty && !coordinator.proxiesMap.isEmpty {
                let safety = coordinator.outboundSafety(for: trimmedOutbound)
                guard safety.isValid else {
                    coordinator.lastErrorMessage = "无法继续：\(safety.summary)"
                    return
                }
            }
            Task {
                await coordinator.updateSettings {
                    $0.wgOutboundName = trimmedOutbound
                    $0.expectedEgressIP = trimmedIP
                    if !trimmedOutbound.isEmpty {
                        $0.outboundByClient[$0.accessMode.rawValue] = trimmedOutbound
                    }
                }
            }
        }
        currentStep = min(totalSteps, currentStep + 1)
    }
}
