import AppKit
import RouteGuardCore
import SwiftUI

public struct SettingsView: View {
    @ObservedObject public var coordinator: AppCoordinator

    @ViewState private var apiURLInput: String = ""
    @ViewState private var manualSecretInput: String = ""
    @ViewState private var wgOutboundInput: String = ""
    @ViewState private var expectedIPInput: String = ""
    @ViewState private var confirmRevokeGuardian: Bool = false
    @ViewState private var snippetCopied: Bool = false

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                headerSection
                clientConnectionSection
                wireGuardOutboundSection
                protectionStrategySection
                guardianSection
                generalSection
                overrideSnippetSection
            }
            .padding(18)
        }
        .onAppear {
            syncLocalFieldsFromCoordinator()
            if coordinator.availableProxies.isEmpty {
                Task { await coordinator.refreshProxies(silent: true) }
            }
        }
        .onChange(of: coordinator.settings) { _, _ in
            syncLocalFieldsFromCoordinator()
        }
        .confirmationDialog(
            "确认撤销内置围栏守护授权？",
            isPresented: $confirmRevokeGuardian,
            titleVisibility: .visible
        ) {
            Button("撤销授权并清理文件", role: .destructive) {
                Task { await coordinator.revokeGuardianAuthorization() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("将先优雅关闭 RouteGuardDaemon 并卸载全部覆盖路由，再通过管理员授权彻底删除 /Library/Application Support/RouteGuard/embedded/、运行目录与 Socket。")
        }
    }

    private func syncLocalFieldsFromCoordinator() {
        apiURLInput = coordinator.settings.clashAPIURL
        wgOutboundInput = coordinator.settings.wgOutboundName
        expectedIPInput = coordinator.settings.expectedEgressIP
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text("设置")
                    .font(.system(size: 16, weight: .bold))
                Text("配置 Clash 客户端接入、专属代理叶子线路、内置围栏守护与覆写片段")
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Button {
                coordinator.showOnboardingSheet = true
            } label: {
                Label("重新打开配置向导", systemImage: "wand.and.stars")
            }
        }
    }

    // MARK: - 1. Client Access & API Connection

    private var clientConnectionSection: some View {
        settingsCard(title: "Clash 客户端接入", subtitle: "支持 FlClash 与 Clash Verge Rev（含 Service Mode Unix Socket），仅允许本机回环或合法本地 Socket") {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("客户端接入模式")
                        .font(.system(size: 12, weight: .medium))

                    HStack(spacing: 10) {
                        accessModeButton(.flClashController)
                        accessModeButton(.vergeController)
                        // 独立 Mihomo 内核（预留）：明确展示为预留且禁用
                        HStack(spacing: 5) {
                            Image(systemName: "clock")
                                .font(.system(size: 11))
                            Text(AccessMode.standaloneCore.displayName)
                                .font(.system(size: 12))
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 6)
                        .foregroundStyle(.secondary.opacity(0.7))
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 7))
                        .overlay(RoundedRectangle(cornerRadius: 7).strokeBorder(Color.secondary.opacity(0.18), lineWidth: 1))
                        .help("独立 Mihomo 内核模式尚未实现，敬请期待")
                    }
                }

                HStack(spacing: 8) {
                    Button {
                        Task { await coordinator.runAutoDiscovery(preferredMode: nil) }
                    } label: {
                        Label("自动读取客户端配置", systemImage: "sparkle.magnifyingglass")
                    }
                    .buttonStyle(.borderedProminent)

                    if let discovered = coordinator.lastDiscovery {
                        let transportLabel = discovered.isServiceMode
                            ? "Service Socket"
                            : (discovered.apiURL.hasPrefix("unix://") ? "Unix Socket" : "HTTP Loopback")
                        Text("已探测：\(transportLabel) · \(discovered.configPath)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("控制接口地址（API URL / Unix Socket）")
                        .font(.system(size: 12, weight: .medium))
                    HStack(spacing: 8) {
                        TextField("http://127.0.0.1:9090 或 unix:///var/run/...", text: $apiURLInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 12, design: .monospaced))
                        Button("保存地址") {
                            let trimmed = apiURLInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            do {
                                _ = try ClashEndpoint.parse(trimmed)
                                Task {
                                    await coordinator.updateSettings { $0.clashAPIURL = trimmed }
                                    coordinator.showNotice("已更新 Clash 控制接口地址")
                                }
                            } catch {
                                coordinator.lastErrorMessage = error.localizedDescription
                            }
                        }
                    }
                }

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text("可选手动 API Secret（仅在覆盖客户端配置密钥时填写）")
                            .font(.system(size: 12, weight: .medium))
                        Spacer()
                        Text(coordinator.hasManualSecretStored ? "当前：已保存手动密钥（Keychain）" : "当前：自动实时读取客户端配置（不触碰 Keychain）")
                            .font(.caption)
                            .foregroundStyle(coordinator.hasManualSecretStored ? .blue : .secondary)
                    }

                    HStack(spacing: 8) {
                        SecureField("留空表示自动读取 FlClash / Clash Verge 配置文件中的 secret", text: $manualSecretInput)
                            .textFieldStyle(.roundedBorder)

                        Button("保存手动密钥") {
                            let value = manualSecretInput
                            manualSecretInput = ""
                            Task { await coordinator.saveManualClashSecret(value) }
                        }
                        .disabled(manualSecretInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                        if coordinator.hasManualSecretStored {
                            Button("清除手动密钥", role: .destructive) {
                                manualSecretInput = ""
                                Task { await coordinator.saveManualClashSecret("") }
                            }
                        }
                    }
                }
            }
        }
    }

    private func accessModeButton(_ mode: AccessMode) -> some View {
        let isSelected = coordinator.settings.accessMode == mode
        return Button {
            Task {
                await coordinator.updateSettings { $0.accessMode = mode }
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: isSelected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 12))
                Text(mode.displayName)
                    .font(.system(size: 12, weight: isSelected ? .semibold : .regular))
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 6.5)
            .background(
                RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                    .fill(isSelected ? Color.accentColor.opacity(0.15) : Color(nsColor: .textBackgroundColor).opacity(0.6))
            )
            .overlay(
                RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                    .strokeBorder(isSelected ? Color.accentColor : AppleDesignTokens.hairlineBorder, lineWidth: isSelected ? 1 : 0.5)
            )
            .appleHoverHighlight(cornerRadius: AppleDesignTokens.controlCornerRadius, hoverOpacity: isSelected ? 0 : 0.04)
            .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
        }
        .buttonStyle(.plain)
    }

    // MARK: - 2. WireGuard Outbound & Expected Egress IP (K5)

    private var wireGuardOutboundSection: some View {
        settingsCard(title: "专属代理线路与出口验证", subtitle: "支持 WireGuard / VLESS / VMess / Shadowsocks / Trojan / Hysteria2 等任意独立代理叶子节点；策略组与 DIRECT / REJECT 等内建节点一律标红禁用") {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 8) {
                    HStack(spacing: 5) {
                        Image(systemName: "network")
                            .font(.system(size: 10.5))
                        Text("当前客户端：\(coordinator.settings.accessMode.shortDisplayName)")
                            .font(.system(size: 11, weight: .medium))
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Color.accentColor.opacity(0.12), in: Capsule())
                    .foregroundStyle(Color.accentColor)

                    if coordinator.isTransitionBlocking {
                        HStack(spacing: 5) {
                            ProgressView()
                                .controlSize(.mini)
                            Text("切换保护屏障已激活（防本地泄漏）")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.purple.opacity(0.14), in: Capsule())
                        .foregroundStyle(.purple)
                    } else if coordinator.isSmartNodeUnsafeSelection {
                        HStack(spacing: 5) {
                            Image(systemName: "lock.shield.fill")
                                .font(.system(size: 10.5))
                            Text("Clash 切至非代理节点 · 已自动封闭")
                                .font(.system(size: 11, weight: .semibold))
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color.purple.opacity(0.14), in: Capsule())
                        .foregroundStyle(.purple)
                    }
                }

                Toggle(isOn: Binding(
                    get: { coordinator.settings.autoFollowActiveNode },
                    set: { newValue in
                        Task { await coordinator.setAutoFollowActiveNode(newValue) }
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("智能识别并跟随 Clash 当前代理节点")
                            .font(.system(size: 12.5, weight: .medium))
                        Text("开启后，在 FlClash / Clash Verge 切换节点、切换订阅或切换客户端时自动识别并同步专属线路；若切至 DIRECT / REJECT，围栏将自动封闭绝不直连。关闭则严格锁定下方指定节点。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Divider()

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
                            await coordinator.updateSettings({
                                $0.wgOutboundName = validName
                                $0.outboundByClient[$0.accessMode.rawValue] = validName
                            }, resyncClash: false)
                            coordinator.showNotice("已选择专属代理线路：\(validName)")
                        }
                    }
                )

                HStack {
                    Button("保存出站名称") {
                        let trimmed = wgOutboundInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        let status = coordinator.outboundSafety(for: trimmed)
                        if !coordinator.proxiesMap.isEmpty && !status.isValid {
                            coordinator.lastErrorMessage = "拒绝保存：\(status.summary)"
                            return
                        }
                        Task {
                            await coordinator.updateSettings({
                                $0.wgOutboundName = trimmed
                                $0.outboundByClient[$0.accessMode.rawValue] = trimmed
                            }, resyncClash: false)
                            coordinator.showNotice("已保存专属线路名称：\(trimmed)")
                        }
                    }
                    .disabled(wgOutboundInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Button("保存并一键修复 Clash 规则") {
                        let trimmed = wgOutboundInput.trimmingCharacters(in: .whitespacesAndNewlines)
                        let status = coordinator.outboundSafety(for: trimmed)
                        if !coordinator.proxiesMap.isEmpty && !status.isValid {
                            coordinator.lastErrorMessage = "拒绝修补：\(status.summary)"
                            return
                        }
                        Task {
                            await coordinator.updateSettings({
                                $0.wgOutboundName = trimmed
                                $0.outboundByClient[$0.accessMode.rawValue] = trimmed
                            }, resyncClash: false)
                            _ = await coordinator.applyOneClickRepair()
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(wgOutboundInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty || coordinator.isPatchingConfig)
                }

                Divider()

                VStack(alignment: .leading, spacing: 6) {
                    Text("预期公网出口 IP（可选，用于出口探针自动比对）")
                        .font(.system(size: 12, weight: .medium))
                    HStack(spacing: 8) {
                        TextField("例如：198.51.100.42", text: $expectedIPInput)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 12, design: .monospaced))
                        Button("保存预期 IP") {
                            let trimmed = expectedIPInput.trimmingCharacters(in: .whitespacesAndNewlines)
                            Task {
                                await coordinator.updateSettings { $0.expectedEgressIP = trimmed }
                                coordinator.showNotice(trimmed.isEmpty ? "已清空预期出口 IP" : "已保存预期出口 IP：\(trimmed)")
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - 3. Protection Failure Action (K5: ONLY blockNetwork / disconnectOnly)

    private var protectionStrategySection: some View {
        settingsCard(title: "保护失效策略（只断网，绝不冻结或强退）", subtitle: "当关闭 VPN、未启动 VPN、内核退出或置顶规则失效时，仅对围栏内应用断网，窗口保持流畅可操作") {
            VStack(alignment: .leading, spacing: 10) {
                Picker("保护失效动作", selection: Binding(
                    get: { coordinator.settings.onCoreDown },
                    set: { newAction in
                        Task {
                            await coordinator.updateSettings { $0.onCoreDown = newAction }
                        }
                    }
                )) {
                    ForEach(CoreDownAction.allCases, id: \.self) { action in
                        Text(action.displayName).tag(action)
                    }
                }
                .pickerStyle(.radioGroup)
                .labelsHidden()

                Text(coordinator.settings.onCoreDown == .blockNetwork
                     ? "推荐：由内置围栏守护（RouteGuardDaemon）毫秒级接管拆分路由，仅对围栏内应用 REJECT 断网，围栏外应用与 Clash 客户端不受影响。"
                     : "提示：「仅断开连接」在 VPN 关闭后无法拦住围栏内应用新发起的本地直连，仅建议在明确不需要断网兜底时使用。")
                    .font(.caption)
                    .foregroundStyle(coordinator.settings.onCoreDown == .blockNetwork ? Color.secondary : Color.orange)
            }
        }
    }

    // MARK: - 4. Built-in Guardian Management (R4 / R8)

    private var guardianSection: some View {
        settingsCard(
            title: "围栏守护（内置断网守护）",
            subtitle: "非驻留架构，不安装 LaunchDaemon；随 RouteFence.app 启停，Cmd+Q 退出时自动卸载全部覆盖路由",
            icon: RouteFenceIconView(
                asset: .guardian,
                fallbackSystemName: "lock.shield.fill",
                size: 28,
                tint: .accentColor
            )
        ) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(spacing: 16) {
                    VStack(alignment: .leading, spacing: 3) {
                        Text("安装状态")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text(installStateLabel)
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundStyle(installStateColor)
                    }

                    Divider().frame(height: 28)

                    VStack(alignment: .leading, spacing: 3) {
                        Text("实时守护状态")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        if let gs = coordinator.guardianStatus {
                            Text(gs.state.displayName)
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(gs.state.color)
                        } else {
                            Text(coordinator.guardianInstallState == .notInstalled ? "未启用" : "未连接")
                                .font(.system(size: 12.5, weight: .semibold))
                                .foregroundStyle(.secondary)
                        }
                    }

                    Divider().frame(height: 28)

                    VStack(alignment: .leading, spacing: 3) {
                        Text("守护二进制版本")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Text("v\(coordinator.guardianStatus?.binaryVersion ?? RouteGuardPaths.daemonBinaryVersion)")
                            .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                    }

                    Spacer()
                }

                if let gs = coordinator.guardianStatus {
                    HStack(spacing: 14) {
                        Text("Daemon PID: \(gs.daemonPID)")
                        if let mihomoPID = gs.mihomoPID {
                            Text("内置 Mihomo PID: \(mihomoPID)")
                        }
                        Text("守护 TUN: \(gs.tunActive ? "活跃" : "待命")")
                        Text("拆分覆盖路由: \(gs.routesInstalled ? "已安装" : "未安装")")
                    }
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                }

                HStack(spacing: 10) {
                    if coordinator.guardianInstallState == .notInstalled {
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
                    } else if coordinator.guardianInstallState == .updateRequired {
                        Button {
                            Task { await coordinator.updateGuardianBinary() }
                        } label: {
                            if coordinator.isAuthorizingGuardian {
                                ProgressView().controlSize(.small)
                            } else {
                                Label("更新守护二进制", systemImage: "arrow.triangle.2.circlepath")
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(coordinator.isAuthorizingGuardian)
                    } else if coordinator.guardianInstallState == .installedUpToDate {
                        Button {
                            Task { await coordinator.updateGuardianBinary() }
                        } label: {
                            Label("重新授权 / 更新守护二进制", systemImage: "arrow.triangle.2.circlepath")
                        }
                        .disabled(coordinator.isAuthorizingGuardian)
                    }

                    if coordinator.guardianInstallState == .installedUpToDate || coordinator.guardianInstallState == .updateRequired {
                        Button(role: .destructive) {
                            confirmRevokeGuardian = true
                        } label: {
                            Label("撤销授权", systemImage: "trash")
                        }
                        .disabled(coordinator.isAuthorizingGuardian)
                    }

                    Button("刷新守护状态") {
                        Task { _ = await coordinator.syncGuardianNow(forceFlushDNS: false) }
                    }
                    .disabled(coordinator.isAuthorizingGuardian)
                }
            }
        }
    }

    private var installStateLabel: String {
        switch coordinator.guardianInstallState {
        case .notInstalled: return "未安装"
        case .installedUpToDate: return "已授权且为最新"
        case .updateRequired: return "检测到新版本，需更新授权"
        case .bundledHelperMissing: return "应用包内缺少守护二进制"
        }
    }

    private var installStateColor: Color {
        switch coordinator.guardianInstallState {
        case .notInstalled: return .secondary
        case .installedUpToDate: return .green
        case .updateRequired: return .orange
        case .bundledHelperMissing: return .red
        }
    }

    // MARK: - 5. General Toggles (allowLAN & Launch at Login R8)

    private var generalSection: some View {
        settingsCard(title: "常规设置", subtitle: "局域网放行策略与系统开机自启") {
            VStack(alignment: .leading, spacing: 12) {
                Toggle(isOn: Binding(
                    get: { coordinator.settings.allowLAN },
                    set: { newValue in
                        Task {
                            await coordinator.updateSettings({ $0.allowLAN = newValue }, resyncClash: true)
                        }
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("放行局域网（allowLAN）")
                            .font(.system(size: 12.5, weight: .medium))
                        Text("开启后允许 LAN / PRIVATE 私网直连规则前置；默认关闭，仅保留本机回环与 WireGuard 服务端 /32 防自环规则。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Divider()

                VStack(alignment: .leading, spacing: 4) {
                    Toggle(isOn: Binding(
                        get: { coordinator.settings.launchAtLogin },
                        set: { newValue in
                            Task { await coordinator.setLaunchAtLogin(newValue) }
                        }
                    )) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("开机自动启动")
                                .font(.system(size: 12.5, weight: .medium))
                            Text("登录 macOS 后自动启动 RouteFence 线路围栏，缩短开机无保护窗口（对 Cmd+Q 手动退出无效）。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(coordinator.bundleEnvironment.requiresRelocationToApplications)

                    if coordinator.bundleEnvironment.requiresRelocationToApplications {
                        HStack(spacing: 6) {
                            Image(systemName: "info.circle.fill")
                                .foregroundStyle(.orange)
                            Text("当前正从磁盘映像（DMG）或安全随机路径（App Translocation）运行，请先将 RouteFence 移入「应用程序」文件夹后再开启开机自动启动。")
                                .font(.caption)
                                .foregroundStyle(.orange)
                        }
                        .padding(.top, 2)
                    }
                }
            }
        }
    }

    // MARK: - 6. Copyable Override Snippets

    private var overrideSnippetSection: some View {
        let snippet = coordinator.currentOverrideSnippet()
        let isVerge = coordinator.settings.accessMode == .vergeController

        return settingsCard(
            title: isVerge ? "Clash Verge Rev 全局扩展脚本片段（Script.js）" : "FlClash / Mihomo 覆写配置片段（YAML）",
            subtitle: "如需手动合并或排查配置，可复制以下由 RouteFence 生成的规范片段"
        ) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text(isVerge ? "JavaScript 全局脚本" : "YAML 覆写片段")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(snippet, forType: .string)
                        snippetCopied = true
                        Task {
                            try? await Task.sleep(nanoseconds: 2_000_000_000)
                            snippetCopied = false
                        }
                    } label: {
                        Label(snippetCopied ? "已复制" : "复制片段", systemImage: snippetCopied ? "checkmark" : "doc.on.doc")
                    }
                    .controlSize(.small)
                }

                ScrollView([.vertical, .horizontal]) {
                    Text(snippet)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(10)
                }
                .frame(minHeight: 150, maxHeight: 240)
                .background(
                    Color(nsColor: .textBackgroundColor).opacity(0.7),
                    in: RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                        .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
                )
            }
        }
    }

    // MARK: - Card Container Helper (Apple System Settings Card)

    private func settingsCard<Content: View>(
        title: String,
        subtitle: String,
        icon: RouteFenceIconView? = nil,
        @ViewBuilder content: () -> Content
    ) -> some View {
        AppleSettingsCard(title: title, subtitle: subtitle, icon: icon, content: content)
    }
}
