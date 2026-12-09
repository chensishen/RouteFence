import AppKit
import Foundation
import RouteGuardCore
import ServiceManagement
import SwiftUI
import UserNotifications

public enum MainTab: String, CaseIterable, Identifiable, Sendable {
    case apps = "应用"
    case stats = "统计"
    case diagnostics = "验证与告警"
    case settings = "设置"

    public var id: String { rawValue }

    public var systemImage: String {
        switch self {
        case .apps: return "square.grid.2x2"
        case .stats: return "chart.bar.xaxis"
        case .diagnostics: return "checkmark.shield"
        case .settings: return "gearshape"
        }
    }
}

public struct AppDetailMetrics: Equatable, Sendable {
    public var summary: TrafficSummary
    public var hourlyBuckets: [TrafficBucket]
    public var dailyBuckets: [TrafficDailyBucket]
    public var topHosts: [HostStat]

    public init(
        summary: TrafficSummary = TrafficSummary(),
        hourlyBuckets: [TrafficBucket] = [],
        dailyBuckets: [TrafficDailyBucket] = [],
        topHosts: [HostStat] = []
    ) {
        self.summary = summary
        self.hourlyBuckets = hourlyBuckets
        self.dailyBuckets = dailyBuckets
        self.topHosts = topHosts
    }
}

@MainActor
public final class AppCoordinator: ObservableObject {
    public static let shared = AppCoordinator()

    private static let manualSecretFlagKey = "com.routeguard.hasManualClashSecret"

    // MARK: - Core Services

    public let bundleEnvironment: AppBundleEnvironment
    private let database: DatabaseManager?
    private let secretStore: SecretStore
    private let discovery: ClashConfigDiscovery
    private let watchdog: WatchdogService
    private let trafficCollector: TrafficCollector?
    private let egressProbeRunner: EgressProbeRunner
    private let bypassInspector: BypassInspector
    private let guardianInstaller: GuardianInstaller
    private let guardianIPCClient: GuardianIPCClient

    // MARK: - Published State

    @Published public var settings: AppSettings = AppSettings()
    @Published public var apps: [ManagedApp] = []
    @Published public var discoveredCLITools: [DiscoveredCLITool] = []
    @Published public var availableProxies: [ClashProxyInfo] = []
    @Published public var proxiesMap: [String: ClashProxyInfo] = [:]
    @Published public var discoveryResults: [ClashDiscoveryResult] = []
    @Published public var lastDiscovery: ClashDiscoveryResult?
    @Published public var hasManualSecretStored: Bool = false

    @Published public var health: HealthStatus = HealthStatus()
    @Published public var liveVPN: LiveVPNStatus = LiveVPNStatus()
    @Published public var guardianInstallState: GuardianInstallationState = .notInstalled
    @Published public var guardianStatus: GuardianStatus?
    @Published public var protectionEvaluation: ProtectionEvaluation = ProtectionEvaluator.evaluate(
        settings: AppSettings(),
        health: HealthStatus(),
        guardianStatus: nil
    )

    @Published public var liveConnections: [LiveConnection] = []
    @Published public var perAppActiveCounts: [String: Int] = [:]
    @Published public var todayAppSummaries: [String: TrafficSummary] = [:]
    @Published public var offRouteAppIDs: Set<String> = []

    @Published public var selectedStatsRange: StatsRange = .today
    @Published public var globalStatsSummary: TrafficSummary = TrafficSummary()
    @Published public var perAppStatsSummaries: [String: TrafficSummary] = [:]
    @Published public var statsHourlyBuckets: [TrafficBucket] = []
    @Published public var statsDailyBuckets: [TrafficDailyBucket] = []

    @Published public var lastProbeResult: EgressProbeResult?
    @Published public var isProbingEgress: Bool = false
    @Published public var bypassFindings: [BypassFinding] = []
    @Published public var lastBypassScanAt: Date?
    @Published public var isScanningBypass: Bool = false
    @Published public var alerts: [AlertRecord] = []

    @Published public var selectedTab: MainTab = .apps
    @Published public var selectedAppID: String?
    @Published public var showOnboardingSheet: Bool = false
    @Published public var isPatchingConfig: Bool = false
    @Published public var isAuthorizingGuardian: Bool = false
    @Published public var isRefreshingProxies: Bool = false
    @Published public var isTransitionBlocking: Bool = false
    @Published public var isSmartNodeUnsafeSelection: Bool = false
    @Published public var smartNodeUnsafeReason: String?
    @Published public var bannerNotice: String?
    @Published public var lastErrorMessage: String?

    /// 由 SwiftUI 场景注入的主窗口唤起动作（用于点击 Dock 图标重新打开主窗口）
    public var openMainWindowAction: (() -> Void)?

    // MARK: - Internal Runtime State

    private var hasStarted: Bool = false
    private var clashClient: ClashAPIClient?
    private var discoveredSecret: String = ""
    private var cachedManualSecret: String?
    private var flushDNSNonce: Int = 0
    private var transitionBlockingCount: Int = 0
    private var lastSyncedGuardianVPNHealthy: Bool?
    private var lastSyncedGuardianRulesValid: Bool?
    private var lastSyncedGuardianOutboundValid: Bool?
    private var lastSyncedGuardianLineDownBlocked: Bool?
    private var lastSyncedGuardianTransitionBlocking: Bool?
    private var lastTodaySummaryRefreshAt: Date = .distantPast
    private var lastHealthPublishAt: Date = .distantPast
    private var lastSecretRefreshAttemptAt: Date = .distantPast
    private var guardianSyncTask: Task<Void, Never>?
    private var consecutiveGuardianIPCFailures: Int = 0
    private var lastSurfacedGuardianErrorMessage: String?
    private var noticeDismissTask: Task<Void, Never>?
    private var notificationAuthRequested: Bool = false
    private var isAutoHealing: Bool = false
    private var isSwitchingClient: Bool = false
    private var isSwitchingOutbound: Bool = false

    // MARK: - Initialization

    public init(
        bundleEnvironment: AppBundleEnvironment = AppBundleEnvironment(),
        database: DatabaseManager? = nil
    ) {
        self.bundleEnvironment = bundleEnvironment
        if let providedDB = database {
            self.database = providedDB
        } else {
            do {
                self.database = try DatabaseManager()
            } catch {
                self.database = nil
                self.lastErrorMessage = "无法初始化本机数据库：\(error.localizedDescription)"
            }
        }
        self.secretStore = SecretStore()
        let discoveryService = ClashConfigDiscovery()
        self.discovery = discoveryService
        self.watchdog = WatchdogService(
            settings: AppSettings(),
            dnsConfigFallback: { mode in
                discoveryService.readDNSConfig(for: mode)
            },
            coreMonitor: CoreProcessMonitor()
        )
        if let db = self.database {
            self.trafficCollector = TrafficCollector(database: db)
        } else {
            self.trafficCollector = nil
        }
        self.egressProbeRunner = EgressProbeRunner(environment: bundleEnvironment)
        self.bypassInspector = BypassInspector()
        self.guardianInstaller = GuardianInstaller()
        self.guardianIPCClient = GuardianIPCClient()
        self.hasManualSecretStored = UserDefaults.standard.bool(forKey: Self.manualSecretFlagKey)
    }

    // MARK: - Lifecycle (R4, R5, R9)

    public func start() {
        guard !hasStarted else { return }
        hasStarted = true

        Task { @MainActor [weak self] in
            await self?.bootstrap()
        }
    }

    private func bootstrap() async {
        // 1. 加载 SQLite 配置与应用，执行 90 天小时桶归档压缩
        if let database {
            do {
                self.settings = try await database.loadSettings()
                self.apps = try await database.fetchApps()
                if selectedAppID == nil {
                    selectedAppID = apps.first?.id
                }
                self.alerts = try await database.recentAlerts(limit: 150)
            } catch {
                self.lastErrorMessage = "读取本机配置失败：\(error.localizedDescription)"
            }
            Task.detached(priority: .utility) {
                _ = try? await database.compactHourlyBuckets(olderThanDays: 90)
            }
        }

        // 2. 同步开机自启状态（不越权修改，仅对齐系统状态）
        if !bundleEnvironment.requiresRelocationToApplications {
            let systemLaunchEnabled = (SMAppService.mainApp.status == .enabled)
            if settings.launchAtLogin != systemLaunchEnabled {
                settings.launchAtLogin = systemLaunchEnabled
                await persistSettingsSilently()
            }
        }

        // 3. 检测内置守护二进制安装状态
        refreshGuardianInstallState()

        // 4. 自动发现 Clash 客户端（FlClash / Clash Verge Rev，优先 Verge Service Mode Socket）
        performAutoDiscoveryOnStartup()

        // 5. 构建 Clash API 客户端（绝不主动触发 Keychain 弹窗，仅在用户曾显式保存手动密钥时读取）
        rebuildClashClient()

        // 6. 如已安装守护二进制，立即作为主应用子进程拉起（R4 / R5）
        if guardianInstaller.isInstalled() {
            let wasRunning = guardianInstaller.runningChildPID() != nil
            if (try? guardianInstaller.startDaemonIfInstalled()) != nil, !wasRunning {
                await waitForGuardianDaemonSocket(timeoutSeconds: 2.0)
            }
        }

        // 7. 启动 WatchdogService（500ms 同步，R5 重启自动恢复武装）
        await configureAndStartWatchdog()

        // 8. 启动 TrafficCollector（1s 增量采集）
        await restartTrafficCollector()

        // 9. 启动 BypassInspector（20s 周期旁路巡检，K2 值拷贝快照）
        await startBypassPeriodicScan()

        // 10. 启动守护进程状态同步与首次配置下发
        startGuardianSyncLoop()
        await syncGuardianNow(forceFlushDNS: false)

        // 11. 加载初始出站列表与流量统计
        await refreshProxies(silent: true)
        await refreshTodaySummaries()
        await refreshStats(for: selectedStatsRange)

        recomputeProtectionEvaluation()

        // 12. 首次运行展示配置向导
        if !settings.onboardingCompleted {
            showOnboardingSheet = true
        }
    }

    /// 休眠唤醒后立即重探测控制口、刷新实时 VPN 状态与出站并重新同步守护进程（R9）
    public func handleSystemWake() async {
        refreshGuardianInstallState()
        let discovered = discovery.discover(preferredMode: settings.accessMode)
        if let discovered {
            lastDiscovery = discovered
            discoveredSecret = discovered.secret
            if discovered.accessMode == .vergeController
                && (discovered.isServiceMode || Self.isExistingUnixSocketURL(discovered.apiURL)) {
                settings.clashAPIURL = discovered.apiURL
            }
        }
        rebuildClashClient()
        await watchdog.updateClient(clashClient)
        await restartTrafficCollector()

        if !isAuthorizingGuardian && guardianInstaller.isInstalled() && guardianInstaller.runningChildPID() == nil {
            if (try? guardianInstaller.startDaemonIfInstalled()) != nil {
                await waitForGuardianDaemonSocket(timeoutSeconds: 2.0)
            }
        }

        _ = await watchdog.pollOnce(forceDelayProbe: false)
        await refreshProxies(silent: true)
        await syncGuardianNow(forceFlushDNS: false)
        recomputeProtectionEvaluation()
    }

    /// 主应用 `Cmd+Q` 退出前调用：停止全部后台循环，并返回供同步关闭守护的句柄（防 `@MainActor` 死锁，R4）
    public func prepareForTermination() -> (installer: GuardianInstaller, ipcClient: GuardianIPCClient, hasDaemon: Bool) {
        guardianSyncTask?.cancel()
        guardianSyncTask = nil
        noticeDismissTask?.cancel()
        noticeDismissTask = nil

        let watchdogRef = watchdog
        let collectorRef = trafficCollector
        let inspectorRef = bypassInspector
        Task.detached(priority: .userInitiated) {
            await watchdogRef.stop()
            await collectorRef?.stopPolling()
            await inspectorRef.stopPeriodicScan()
        }

        let hasDaemon = guardianInstaller.isInstalled() || guardianInstaller.runningChildPID() != nil
        return (guardianInstaller, guardianIPCClient, hasDaemon)
    }

    // MARK: - Discovery & Clash Client

    private func runningClientModes() -> Set<AccessMode> {
        let cores = CoreProcessMonitor().detectCoreProcesses(includeEmbedded: false)
        var modes: Set<AccessMode> = []
        for core in cores {
            switch core.clientKind {
            case .flClash:
                modes.insert(.flClashController)
            case .clashVerge:
                modes.insert(.vergeController)
            case .mihomo, .routeGuardEmbedded:
                break
            }
        }
        return modes
    }

    private func syncRuleProviderPaths(for mode: AccessMode) {
        switch mode {
        case .flClashController:
            let patcher = FlClashConfigPatcher(
                managedProviderName: settings.ruleProviderName,
                blockProviderName: settings.blockRuleProviderName
            )
            settings.ruleProviderPath = patcher.managedRuleFileURL.path
            settings.blockRuleProviderPath = patcher.blockRuleFileURL.path
        case .vergeController:
            // Clash Verge Rev 使用 Merge.yaml / Script.js 内联规则集，清空遗留的 FlClash 文件路径
            settings.ruleProviderPath = ""
            settings.blockRuleProviderPath = ""
        case .standaloneCore:
            break
        }
    }

    private static func isExistingUnixSocketURL(_ rawURL: String) -> Bool {
        let trimmed = rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
        let path: String
        if trimmed.hasPrefix("unix://") {
            path = String(trimmed.dropFirst("unix://".count))
        } else if trimmed.hasPrefix("/") {
            path = trimmed
        } else {
            return false
        }
        return !path.isEmpty && FileManager.default.fileExists(atPath: path)
    }

    private func performAutoDiscoveryOnStartup() {
        let all = discovery.discoverAll()
        discoveryResults = all
        let running = runningClientModes()

        if !settings.onboardingCompleted && !settings.hasConfiguredOutbound {
            if let preferred = discovery.discover(preferredMode: nil, runningClients: running) {
                lastDiscovery = preferred
                settings.accessMode = preferred.accessMode
                settings.clashAPIURL = preferred.apiURL
                discoveredSecret = preferred.secret
                syncRuleProviderPaths(for: preferred.accessMode)
                Task { await persistSettingsSilently() }
            }
        } else if let matched = discovery.discover(preferredMode: settings.accessMode, runningClients: running) {
            lastDiscovery = matched
            discoveredSecret = matched.secret
            var changed = false
            let currentURL = settings.clashAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
            if currentURL.isEmpty {
                settings.clashAPIURL = matched.apiURL
                changed = true
            } else if settings.accessMode == .vergeController
                        && currentURL != matched.apiURL
                        && Self.isExistingUnixSocketURL(matched.apiURL)
                        && !Self.isExistingUnixSocketURL(currentURL) {
                // Clash Verge 在 Service Mode 与 Sidecar Mode 之间切换时，自动对齐到当前存活 Socket
                settings.clashAPIURL = matched.apiURL
                changed = true
            }
            if settings.accessMode == .vergeController && !settings.ruleProviderPath.isEmpty {
                syncRuleProviderPaths(for: .vergeController)
                changed = true
            }
            if changed {
                Task { await persistSettingsSilently() }
            }
        } else {
            discoveredSecret = discovery.readSecret(for: settings.accessMode)
        }
    }

    /// 手动点击「自动读取客户端配置」（设置页 & 配置向导）
    public func runAutoDiscovery(preferredMode: AccessMode? = nil) async {
        let all = discovery.discoverAll()
        discoveryResults = all
        let running = runningClientModes()

        let targetMode = preferredMode
        guard let result = discovery.discover(preferredMode: targetMode, runningClients: running)
            ?? discovery.discover(preferredMode: nil, runningClients: running) else {
            lastErrorMessage = "未在本机检测到 FlClash 或 Clash Verge Rev 配置文件，请确认客户端已安装并至少运行过一次。"
            return
        }

        let modeChanged = settings.accessMode != result.accessMode
        await withTransitionBarrier {
            await trafficCollector?.stopPolling()
            await trafficCollector?.resetState()
            await trafficCollector?.beginReloadSuppression()
            liveConnections = []
            perAppActiveCounts = [:]
            offRouteAppIDs = []

            if modeChanged {
                recordValidOutboundIfSafe(settings.wgOutboundName, for: settings.accessMode)
            }
            lastDiscovery = result
            settings.accessMode = result.accessMode
            settings.clashAPIURL = result.apiURL
            discoveredSecret = result.secret
            syncRuleProviderPaths(for: result.accessMode)

            if modeChanged {
                proxiesMap = [:]
                availableProxies = []
                isSmartNodeUnsafeSelection = false
                smartNodeUnsafeReason = nil
                if let remembered = rememberedOutbound(for: result.accessMode) {
                    settings.wgOutboundName = remembered
                }
            }

            await persistSettings()
            rebuildClashClient()
            await watchdog.updateSettings(settings)
            await watchdog.updateClient(clashClient)
            await refreshProxiesInternal(
                silent: false,
                allowCrossClientFallback: false,
                restartCollectorOnRecover: false
            )

            if modeChanged, !proxiesMap.isEmpty {
                let resolution = SmartOutboundResolver.resolve(
                    currentOutbound: settings.wgOutboundName,
                    rememberedOutbound: rememberedOutbound(for: result.accessMode),
                    proxies: proxiesMap,
                    autoFollowActiveNode: settings.autoFollowActiveNode
                )
                await applyResolvedOutboundAfterClientSwitch(
                    resolution,
                    targetMode: result.accessMode,
                    showAutoSwitchNotice: false
                )
            }

            await trafficCollector?.beginReloadSuppression()
            await restartTrafficCollector()
            await trafficCollector?.endReloadSuppression()
        }

        let modeDesc: String
        if result.isServiceMode {
            modeDesc = "\(result.accessMode.displayName)（Service Socket）"
        } else if result.apiURL.hasPrefix("unix://") {
            modeDesc = "\(result.accessMode.displayName)（Unix Socket）"
        } else {
            modeDesc = result.accessMode.displayName
        }
        showNotice("已自动读取：\(modeDesc) → \(result.apiURL)")
    }

    private func resolvedClashSecret() -> String {
        if hasManualSecretStored {
            if let cachedManualSecret {
                return cachedManualSecret
            }
            if let loaded = try? secretStore.loadManualSecret(), !loaded.isEmpty {
                cachedManualSecret = loaded
                return loaded
            }
        }
        if let discovered = discovery.discover(preferredMode: settings.accessMode) {
            discoveredSecret = discovered.secret
            return discovered.secret
        }
        return discoveredSecret
    }

    public func saveManualClashSecret(_ secret: String) async {
        let trimmed = secret.trimmingCharacters(in: .whitespacesAndNewlines)
        do {
            if trimmed.isEmpty {
                try secretStore.deleteManualSecret()
                cachedManualSecret = nil
                hasManualSecretStored = false
                UserDefaults.standard.set(false, forKey: Self.manualSecretFlagKey)
                showNotice("已清除手动密钥，将自动读取客户端配置文件密钥")
            } else {
                try secretStore.saveManualSecret(trimmed)
                cachedManualSecret = trimmed
                hasManualSecretStored = true
                UserDefaults.standard.set(true, forKey: Self.manualSecretFlagKey)
                showNotice("手动 Clash 密钥已加密保存至系统钥匙串")
            }
            rebuildClashClient()
            await watchdog.updateClient(clashClient)
            await restartTrafficCollector()
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            await refreshProxies(silent: true)
        } catch {
            lastErrorMessage = "保存手动密钥失败：\(error.localizedDescription)"
        }
    }

    private func rebuildClashClient() {
        let urlStr = settings.clashAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !urlStr.isEmpty else {
            clashClient = nil
            return
        }
        do {
            clashClient = try ClashAPIClient(urlString: urlStr, secret: resolvedClashSecret())
        } catch {
            clashClient = nil
        }
    }

    public func refreshProxies(silent: Bool = false, allowCrossClientFallback: Bool = false) async {
        await refreshProxiesInternal(
            silent: silent,
            allowCrossClientFallback: allowCrossClientFallback,
            restartCollectorOnRecover: true
        )
    }

    private func refreshProxiesInternal(
        silent: Bool,
        allowCrossClientFallback: Bool,
        restartCollectorOnRecover: Bool
    ) async {
        // 每次刷新前实时重读当前客户端配置中的最新密钥，避免 Clash 重启后使用旧随机 secret 触发 401（K6）
        if !hasManualSecretStored {
            if let discovered = discovery.discover(preferredMode: settings.accessMode) {
                discoveredSecret = discovered.secret
            }
            rebuildClashClient()
        }

        isRefreshingProxies = true
        defer { isRefreshingProxies = false }

        if let client = clashClient {
            do {
                let merged = try await fetchMergedProxies(using: client)
                proxiesMap = merged
                availableProxies = Self.sortProxies(Array(merged.values))
                if !silent {
                    lastErrorMessage = nil
                }
                return
            } catch {
                // K6: 遇到 401 或连接失败时，优先探测当前接入模式下的全部候选端点（如 Verge Service Socket / Sidecar Socket / HTTP）
                if let recovered = await attemptAutoRecoverProxyClient(
                    allowCrossClientFallback: allowCrossClientFallback,
                    restartCollectorOnRecover: restartCollectorOnRecover
                ) {
                    do {
                        let merged = try await fetchMergedProxies(using: recovered)
                        proxiesMap = merged
                        availableProxies = Self.sortProxies(Array(merged.values))
                        if !silent {
                            lastErrorMessage = nil
                        }
                        return
                    } catch {
                        if !silent {
                            lastErrorMessage = "读取 Clash 代理列表失败（\(settings.clashAPIURL)）：\(error.localizedDescription)"
                        }
                        return
                    }
                }
                if !silent {
                    lastErrorMessage = "读取 Clash 代理列表失败（\(settings.clashAPIURL)）：\(error.localizedDescription)"
                }
                return
            }
        }

        // clashClient 为空时尝试自动探测存活客户端
        if let recovered = await attemptAutoRecoverProxyClient(
            allowCrossClientFallback: allowCrossClientFallback,
            restartCollectorOnRecover: restartCollectorOnRecover
        ) {
            do {
                let merged = try await fetchMergedProxies(using: recovered)
                proxiesMap = merged
                availableProxies = Self.sortProxies(Array(merged.values))
                if !silent {
                    lastErrorMessage = nil
                }
                return
            } catch {
                if !silent {
                    lastErrorMessage = "读取 Clash 代理列表失败（\(settings.clashAPIURL)）：\(error.localizedDescription)"
                }
                return
            }
        }

        if !silent {
            lastErrorMessage = "Clash 控制接口地址无效或客户端未运行，请先启动 FlClash / Clash Verge Rev 后点击「自动读取客户端配置」。"
        }
    }

    private func fetchMergedProxies(using client: ClashAPIClient) async throws -> [String: ClashProxyInfo] {
        let response = try await client.getProxies()
        var merged = response.proxies
        // 兼容合并 /providers/proxies 中可能存在的独立代理节点
        if let providersResp = try? await client.getProxyProviders() {
            for provider in providersResp.providers.values {
                for proxy in provider.proxies ?? [] {
                    let key = proxy.name.trimmingCharacters(in: .whitespacesAndNewlines)
                    guard !key.isEmpty, merged[key] == nil else { continue }
                    merged[key] = proxy
                }
            }
        }
        return merged
    }

    private func attemptAutoRecoverProxyClient(
        allowCrossClientFallback: Bool,
        restartCollectorOnRecover: Bool = true
    ) async -> ClashAPIClient? {
        let all = discovery.discoverAll()
        discoveryResults = all

        // 1. 始终优先尝试当前选定 accessMode 的全部候选端点（例如 Verge 的 Service Socket -> Sidecar Socket -> HTTP），绝不静默把用户切回旧客户端
        var candidates = discovery.discoverCandidates(for: settings.accessMode)

        // 2. 仅在明确允许跨客户端回退时（如首次未配置启动）才尝试其他客户端
        if allowCrossClientFallback {
            let running = runningClientModes()
            let otherClients = all
                .filter { $0.accessMode != settings.accessMode }
                .sorted { lhs, rhs in
                    let lRun = running.contains(lhs.accessMode) ? 0 : 1
                    let rRun = running.contains(rhs.accessMode) ? 0 : 1
                    if lRun != rRun { return lRun < rRun }
                    return lhs.isServiceMode && !rhs.isServiceMode
                }
            candidates.append(contentsOf: otherClients)
        }

        var seenKeys = Set<String>()
        for candidate in candidates {
            let dedupeKey = "\(candidate.accessMode.rawValue)|\(candidate.apiURL)"
            guard seenKeys.insert(dedupeKey).inserted else { continue }
            let effectiveSecret = hasManualSecretStored ? resolvedClashSecret() : candidate.secret
            guard let candidateClient = try? ClashAPIClient(urlString: candidate.apiURL, secret: effectiveSecret) else {
                continue
            }
            if (try? await candidateClient.getProxies()) != nil {
                lastDiscovery = candidate
                settings.accessMode = candidate.accessMode
                settings.clashAPIURL = candidate.apiURL
                syncRuleProviderPaths(for: candidate.accessMode)
                discoveredSecret = candidate.secret
                clashClient = candidateClient
                await persistSettingsSilently()
                await watchdog.updateSettings(settings)
                await watchdog.updateClient(candidateClient)
                if restartCollectorOnRecover && !isSwitchingClient {
                    await restartTrafficCollector()
                }
                return candidateClient
            }
        }
        return nil
    }

    private static func sortProxies(_ list: [ClashProxyInfo]) -> [ClashProxyInfo] {
        list.sorted { lhs, rhs in
            let lRank = proxySortRank(lhs)
            let rRank = proxySortRank(rhs)
            if lRank != rRank { return lRank < rRank }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
    }

    private static func proxySortRank(_ proxy: ClashProxyInfo) -> Int {
        if proxy.isSelectableProxyLeaf { return 0 }
        if proxy.isBuiltInNonProxy { return 1 }
        return 2
    }

    public func outboundSafety(for outboundName: String) -> OutboundSafetyStatus {
        ClashRuleValidator.validateOutboundSafety(outboundName: outboundName, proxies: proxiesMap)
    }

    // MARK: - Unified Switches (M3.8 / R3)

    public func toggleMasterEnabled(_ enabled: Bool) async {
        guard settings.masterEnabled != enabled else { return }
        settings.masterEnabled = enabled
        let affectedApps = apps.filter(\.enabled)

        if !enabled {
            isSmartNodeUnsafeSelection = false
            smartNodeUnsafeReason = nil
            await persistSettings()
            await watchdog.updateSettings(settings)

            // 关闭总开关时先让守护立即切入 .paused 释放路由并刷新 DNS，再清理 Clash 规则与存量连接
            flushDNSNonce += 1
            _ = await syncGuardianNow(forceFlushDNS: true)

            await trafficCollector?.beginReloadSuppression()
            await syncWatchdogExpectedRuleCounts()
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: false)
            await closeConnectionsForApps(affectedApps)
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            await trafficCollector?.endReloadSuppression()
            _ = await syncGuardianNow(forceFlushDNS: true)
            recomputeProtectionEvaluation()
        } else {
            await persistSettings()
            await watchdog.updateSettings(settings)

            await withTransitionBarrier {
                await trafficCollector?.beginReloadSuppression()
                await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: true)
                await syncWatchdogExpectedRuleCounts()
                await closeConnectionsForApps(affectedApps)
                _ = await watchdog.pollOnce(forceDelayProbe: false)
                await trafficCollector?.endReloadSuppression()
            }
            recomputeProtectionEvaluation()
        }
    }

    public func toggleLineEnabled(_ enabled: Bool) async {
        guard settings.lineEnabled != enabled else { return }
        settings.lineEnabled = enabled
        await persistSettings()
        await watchdog.updateSettings(settings)
        await trafficCollector?.beginReloadSuppression()

        let affectedApps = apps.filter(\.enabled)
        if enabled {
            // 恢复专属线路时先下调 block 预期条数，再清 Clash 阻断规则、断旧连、核验健康度并刷新 DNS
            await syncWatchdogExpectedRuleCounts()
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: settings.masterEnabled)
            await closeConnectionsForApps(affectedApps)
            flushDNSNonce += 1
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            _ = await syncGuardianNow(forceFlushDNS: true)
        } else {
            // 关闭专属线路时先写入并校验 managed-apps-block，再上调预期条数并切断已有连接
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: settings.masterEnabled)
            await syncWatchdogExpectedRuleCounts()
            await closeConnectionsForApps(affectedApps)
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            _ = await syncGuardianNow(forceFlushDNS: false)
        }

        await trafficCollector?.endReloadSuppression()
        recomputeProtectionEvaluation()
    }

    // MARK: - Managed Apps CRUD (R1 / R3 / 6.1)

    public func addApp(bundleURL: URL) async {
        let standardizedPath = AppPathMatcher.normalizePath(bundleURL.path)
        guard !standardizedPath.isEmpty else {
            lastErrorMessage = "无效的应用路径。"
            return
        }

        if !standardizedPath.lowercased().hasSuffix(".app") {
            switch CLIToolDiscovery.resolveCustomCommand(standardizedPath, customName: nil) {
            case .success(let tool):
                _ = await addCLITool(tool)
            case .failure(let err):
                lastErrorMessage = err.localizedDescription
            }
            return
        }

        if ProcessController.isProtectedSystemOrClashPath(standardizedPath) {
            lastErrorMessage = "安全拒绝：不能将系统关键路径、Clash 客户端或 RouteFence 自身加入围栏（\(standardizedPath)）。"
            return
        }

        if apps.contains(where: { $0.bundlePath == standardizedPath }) {
            lastErrorMessage = "该应用已在围栏列表中：\(bundleURL.deletingPathExtension().lastPathComponent)"
            return
        }

        let bundle = Bundle(url: bundleURL)
        let info = bundle?.infoDictionary
        let displayName = (info?["CFBundleDisplayName"] as? String)
            ?? (info?["CFBundleName"] as? String)
            ?? bundleURL.deletingPathExtension().lastPathComponent
        let bundleID = bundle?.bundleIdentifier ?? bundleURL.lastPathComponent

        let newApp = ManagedApp(
            name: displayName,
            bundleID: bundleID,
            bundlePath: standardizedPath,
            extraPaths: [],
            enabled: true,
            blockNetwork: true
        )

        do {
            try await database?.upsertApp(newApp)
            apps.append(newApp)
            selectedAppID = newApp.id
            await syncAfterAppFenced([newApp])
            showNotice("已将「\(newApp.name)」加入围栏")
        } catch {
            lastErrorMessage = "添加应用失败：\(error.localizedDescription)"
        }
    }

    public func isCLIToolAdded(_ tool: DiscoveredCLITool) -> Bool {
        let targetBundleID = "cli:\(tool.id)"
        let normalizedPrimary = AppPathMatcher.normalizePath(tool.primaryPath)
        let canonicalPrimary = normalizedPrimary.isEmpty ? "" : AppPathMatcher.canonicalPath(normalizedPrimary)

        return apps.contains { app in
            if app.bundleID == targetBundleID {
                return true
            }
            let appNormalizedPath = AppPathMatcher.normalizePath(app.bundlePath)
            guard !normalizedPrimary.isEmpty, !appNormalizedPath.isEmpty else {
                return false
            }
            if appNormalizedPath == normalizedPrimary {
                return true
            }
            if !canonicalPrimary.isEmpty {
                if appNormalizedPath == canonicalPrimary || AppPathMatcher.canonicalPath(appNormalizedPath) == canonicalPrimary {
                    return true
                }
            }
            return false
        }
    }

    public func refreshDiscoveredCLITools() {
        discoveredCLITools = CLIToolDiscovery.discoverInstalledTools()
    }

    public func addCLITool(_ tool: DiscoveredCLITool) async -> Bool {
        guard !isCLIToolAdded(tool) else {
            lastErrorMessage = "该命令行工具已在围栏列表中：\(tool.displayName)"
            return false
        }
        guard let newApp = tool.toManagedApp(enabled: true) else {
            lastErrorMessage = "无法添加「\(tool.displayName)」：工具未安装或属于系统/Clash 受保护路径。"
            return false
        }

        do {
            try await database?.upsertApp(newApp)
            apps.append(newApp)
            selectedAppID = newApp.id
            lastErrorMessage = nil
            await syncAfterAppFenced([newApp])
            showNotice("已将命令行工具「\(newApp.name)」加入围栏")
            return true
        } catch {
            lastErrorMessage = "添加命令行工具失败：\(error.localizedDescription)"
            return false
        }
    }

    public func addCustomCLIExecutable(name: String?, pathOrCommand: String) async -> Bool {
        switch CLIToolDiscovery.resolveCustomCommand(pathOrCommand, customName: name) {
        case .failure(let err):
            lastErrorMessage = err.localizedDescription
            return false
        case .success(let tool):
            return await addCLITool(tool)
        }
    }

    public func removeApp(_ app: ManagedApp) async {
        do {
            try await database?.deleteApp(id: app.id)
            apps.removeAll { $0.id == app.id }
            if selectedAppID == app.id {
                selectedAppID = apps.first?.id
            }
            if app.enabled {
                await syncAfterAppUnfenced([app], verifyClash: settings.masterEnabled)
            } else {
                await syncWatchdogExpectedRuleCounts()
                recomputeProtectionEvaluation()
            }
            showNotice("已移除「\(app.name)」")
        } catch {
            lastErrorMessage = "移除应用失败：\(error.localizedDescription)"
        }
    }

    public func setAppEnabled(_ app: ManagedApp, enabled: Bool) async {
        guard let idx = apps.firstIndex(where: { $0.id == app.id }) else { return }
        guard apps[idx].enabled != enabled else { return }

        apps[idx].enabled = enabled
        let updated = apps[idx]
        do {
            try await database?.setAppEnabled(id: updated.id, enabled: enabled)
            if enabled {
                await syncAfterAppFenced([updated])
            } else {
                await syncAfterAppUnfenced([updated], verifyClash: settings.masterEnabled)
            }
        } catch {
            apps[idx].enabled = !enabled
            lastErrorMessage = "更新围栏状态失败：\(error.localizedDescription)"
        }
    }

    public func updateExtraPaths(appID: String, paths: [String]) async {
        guard let idx = apps.firstIndex(where: { $0.id == appID }) else { return }

        var cleaned: [String] = []
        for raw in paths {
            let norm = AppPathMatcher.normalizePath(raw)
            guard !norm.isEmpty else { continue }
            guard norm.hasPrefix("/") else {
                lastErrorMessage = "扩展路径必须为绝对路径：\(raw)"
                return
            }
            guard !ProcessController.isProtectedSystemOrClashPath(norm) else {
                lastErrorMessage = "安全拒绝：不能将系统或 Clash 受保护路径加入扩展路径（\(norm)）。"
                return
            }
            if !cleaned.contains(norm) {
                cleaned.append(norm)
            }
        }

        do {
            try await database?.updateExtraPaths(id: appID, extraPaths: cleaned)
            apps[idx].extraPaths = cleaned
            await trafficCollector?.beginReloadSuppression()
            await syncRulesToClash(
                suppressOfflineError: true,
                verifyAndAutoRepair: settings.masterEnabled && apps[idx].enabled
            )
            await syncWatchdogExpectedRuleCounts()
            if apps[idx].enabled {
                await closeConnectionsForApps([apps[idx]])
            }
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            _ = await syncGuardianNow(forceFlushDNS: false)
            await trafficCollector?.endReloadSuppression()
            recomputeProtectionEvaluation()
            showNotice("已更新「\(apps[idx].name)」的扩展路径")
        } catch {
            lastErrorMessage = "保存扩展路径失败：\(error.localizedDescription)"
        }
    }

    private func syncAfterAppFenced(_ targetApps: [ManagedApp]) async {
        await trafficCollector?.beginReloadSuppression()
        if settings.masterEnabled {
            if !health.isVPNActive {
                _ = await syncGuardianNow(forceFlushDNS: false)
            }
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: true)
            await syncWatchdogExpectedRuleCounts()
            await closeConnectionsForApps(targetApps)
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            flushDNSNonce += 1
            _ = await syncGuardianNow(forceFlushDNS: false)
        } else {
            await syncWatchdogExpectedRuleCounts()
            _ = await syncGuardianNow(forceFlushDNS: false)
        }
        await trafficCollector?.endReloadSuppression()
        recomputeProtectionEvaluation()
    }

    private func syncAfterAppUnfenced(_ targetApps: [ManagedApp], verifyClash: Bool) async {
        await trafficCollector?.beginReloadSuppression()
        await syncWatchdogExpectedRuleCounts()
        flushDNSNonce += 1
        if !health.isVPNActive || apps.allSatisfy({ !$0.enabled }) {
            _ = await syncGuardianNow(forceFlushDNS: true)
        }
        await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: verifyClash)
        await closeConnectionsForApps(targetApps)
        _ = await watchdog.pollOnce(forceDelayProbe: false)
        _ = await syncGuardianNow(forceFlushDNS: true)
        await trafficCollector?.endReloadSuppression()
        recomputeProtectionEvaluation()
    }

    // MARK: - Settings Persistence & One-Click Repair (R5, R6, R8, K5)

    public func updateSettings(_ mutate: (inout AppSettings) -> Void, resyncClash: Bool = false) async {
        let previousURL = settings.clashAPIURL
        let previousMode = settings.accessMode
        let previousOutbound = settings.wgOutboundName
        let previousAutoFollow = settings.autoFollowActiveNode
        mutate(&settings)

        let modeChanged = previousMode != settings.accessMode
        let urlChanged = previousURL != settings.clashAPIURL
        let outboundChanged = previousOutbound != settings.wgOutboundName
        let needsTransitionBarrier = modeChanged || urlChanged || outboundChanged || resyncClash

        if outboundChanged {
            let trimmedOutbound = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
            settings.wgOutboundName = trimmedOutbound
            if !trimmedOutbound.isEmpty {
                let isSafeToRemember = proxiesMap.isEmpty
                    ? !ClashProxyInfo.builtInNonProxyNames.contains(trimmedOutbound.uppercased())
                    : ClashRuleValidator.validateOutboundSafety(outboundName: trimmedOutbound, proxies: proxiesMap).isValid
                if isSafeToRemember {
                    settings.outboundByClient[settings.accessMode.rawValue] = trimmedOutbound
                    isSmartNodeUnsafeSelection = false
                    smartNodeUnsafeReason = nil
                }
            }
        }

        if needsTransitionBarrier {
            await withTransitionBarrier {
                if modeChanged || urlChanged {
                    await trafficCollector?.stopPolling()
                    await trafficCollector?.resetState()
                    await trafficCollector?.beginReloadSuppression()
                    liveConnections = []
                    perAppActiveCounts = [:]
                    offRouteAppIDs = []
                }

                if modeChanged {
                    recordValidOutboundIfSafe(previousOutbound, for: previousMode)
                    // 切换客户端时立即清空旧客户端的代理节点缓存，并同步/清理规则集文件路径
                    proxiesMap = [:]
                    availableProxies = []
                    isSmartNodeUnsafeSelection = false
                    smartNodeUnsafeReason = nil
                    syncRuleProviderPaths(for: settings.accessMode)

                    if let remembered = rememberedOutbound(for: settings.accessMode) {
                        settings.wgOutboundName = remembered
                    }

                    if let discovered = discovery.discover(preferredMode: settings.accessMode) {
                        lastDiscovery = discovered
                        discoveredSecret = discovered.secret
                        if previousURL == settings.clashAPIURL {
                            settings.clashAPIURL = discovered.apiURL
                        }
                    } else {
                        discoveredSecret = discovery.readSecret(for: settings.accessMode)
                    }
                }

                await persistSettings()
                await watchdog.updateSettings(settings)

                if modeChanged || urlChanged {
                    rebuildClashClient()
                    await watchdog.updateClient(clashClient)
                    await refreshProxiesInternal(
                        silent: false,
                        allowCrossClientFallback: false,
                        restartCollectorOnRecover: false
                    )

                    if modeChanged, !proxiesMap.isEmpty {
                        let resolution = SmartOutboundResolver.resolve(
                            currentOutbound: settings.wgOutboundName,
                            rememberedOutbound: rememberedOutbound(for: settings.accessMode),
                            proxies: proxiesMap,
                            autoFollowActiveNode: settings.autoFollowActiveNode
                        )
                        await applyResolvedOutboundAfterClientSwitch(
                            resolution,
                            targetMode: settings.accessMode,
                            showAutoSwitchNotice: false
                        )
                    } else if outboundChanged
                                && !modeChanged
                                && settings.hasConfiguredOutbound
                                && settings.accessMode.isImplemented
                                && clashClient != nil {
                        let repaired = await applyOneClickRepair()
                        if !repaired {
                            await syncRulesToClash(suppressOfflineError: true)
                            await syncWatchdogExpectedRuleCounts()
                        }
                        await closeConnectionsForApps(apps.filter(\.enabled))
                    }

                    if resyncClash {
                        await syncRulesToClash(suppressOfflineError: true)
                        await syncWatchdogExpectedRuleCounts()
                        await closeConnectionsForApps(apps.filter(\.enabled))
                    }

                    await trafficCollector?.beginReloadSuppression()
                    await restartTrafficCollector()
                    await trafficCollector?.endReloadSuppression()
                } else if outboundChanged
                            && !modeChanged
                            && settings.hasConfiguredOutbound
                            && settings.accessMode.isImplemented
                            && clashClient != nil {
                    await trafficCollector?.beginReloadSuppression()
                    let repaired = await applyOneClickRepair()
                    if !repaired {
                        await syncRulesToClash(suppressOfflineError: true)
                        await syncWatchdogExpectedRuleCounts()
                    }
                    await closeConnectionsForApps(apps.filter(\.enabled))
                    await trafficCollector?.endReloadSuppression()
                } else if resyncClash {
                    await trafficCollector?.beginReloadSuppression()
                    await syncRulesToClash(suppressOfflineError: true)
                    await syncWatchdogExpectedRuleCounts()
                    await closeConnectionsForApps(apps.filter(\.enabled))
                    await trafficCollector?.endReloadSuppression()
                }
            }
        } else {
            await persistSettings()
            await watchdog.updateSettings(settings)
            await syncGuardianNow(forceFlushDNS: false)
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            recomputeProtectionEvaluation()
        }

        if previousAutoFollow != settings.autoFollowActiveNode {
            await handleAutoFollowSettingChanged(enabled: settings.autoFollowActiveNode)
        }
    }

    public func setAutoFollowActiveNode(_ enabled: Bool) async {
        guard settings.autoFollowActiveNode != enabled else { return }
        await updateSettings({ $0.autoFollowActiveNode = enabled }, resyncClash: false)
    }

    private func handleAutoFollowSettingChanged(enabled: Bool) async {
        if enabled {
            if !proxiesMap.isEmpty {
                await handleLiveProxiesUpdated(proxiesMap)
            }
            if !isSmartNodeUnsafeSelection {
                showNotice("已开启智能识别并跟随 Clash 当前代理节点")
            }
        } else {
            if isSmartNodeUnsafeSelection {
                let resolution = SmartOutboundResolver.resolve(
                    currentOutbound: settings.wgOutboundName,
                    rememberedOutbound: rememberedOutbound(for: settings.accessMode),
                    proxies: proxiesMap,
                    autoFollowActiveNode: false
                )
                switch resolution {
                case .keepCurrent:
                    isSmartNodeUnsafeSelection = false
                    smartNodeUnsafeReason = nil
                    await syncRulesToClash(suppressOfflineError: true)
                    await syncWatchdogExpectedRuleCounts()
                    await syncGuardianNow(forceFlushDNS: true)
                    recomputeProtectionEvaluation()
                case .switchTo(let newName, _, _, _):
                    await applySmartOutboundSwitch(newName: newName, detail: "已切换为严格锁定模式：\(newName)")
                case .unsafeActiveSelection, .unavailable:
                    break
                }
            }
            showNotice("已关闭智能跟随，严格锁定当前指定的独立代理节点")
        }
    }

    public func setLaunchAtLogin(_ enabled: Bool) async {
        guard !bundleEnvironment.requiresRelocationToApplications else {
            lastErrorMessage = "请先将 RouteFence 移入「应用程序」文件夹后再开启开机自动启动。"
            return
        }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try await SMAppService.mainApp.unregister()
            }
            settings.launchAtLogin = (SMAppService.mainApp.status == .enabled)
            await persistSettings()
        } catch {
            settings.launchAtLogin = (SMAppService.mainApp.status == .enabled)
            lastErrorMessage = "更新开机自动启动失败：\(error.localizedDescription)"
        }
    }

    public func completeOnboarding() async {
        settings.onboardingCompleted = true
        showOnboardingSheet = false
        await persistSettings()
        if settings.hasConfiguredOutbound {
            await watchdog.arm()
        }
        _ = await watchdog.pollOnce(forceDelayProbe: false)
        await syncGuardianNow(forceFlushDNS: false)
        recomputeProtectionEvaluation()
    }

    /// 一键修补 Clash 配置并热重载（全程抑制 Watchdog 测速与 TrafficCollector off_route 误报，并启用零泄漏切换屏障）
    @discardableResult
    public func applyOneClickRepair() async -> Bool {
        let outbound = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            lastErrorMessage = "请先在设置或向导中指定专属代理叶子出站，再执行一键修复。"
            return false
        }

        if !proxiesMap.isEmpty {
            let safety = ClashRuleValidator.validateOutboundSafety(outboundName: outbound, proxies: proxiesMap)
            guard safety.isValid else {
                lastErrorMessage = "拒绝修补：\(safety.summary)。请先切换为非策略组的独立代理叶子节点。"
                return false
            }
        }

        guard let client = clashClient else {
            lastErrorMessage = "Clash 控制接口地址无效，请先自动读取或填写有效的本机控制接口。"
            return false
        }

        guard settings.accessMode.isImplemented else {
            lastErrorMessage = "独立 Mihomo 内核模式尚未实现，请选择 FlClash 或 Clash Verge Rev。"
            return false
        }

        return await withTransitionBarrier {
            isPatchingConfig = true
            await watchdog.beginConfigReload()
            await trafficCollector?.beginReloadSuppression()

            let ruleSets = buildCurrentRuleSets()

            var repairSucceeded = true

            do {
                switch settings.accessMode {
                case .flClashController:
                    let patcher = FlClashConfigPatcher(
                        managedProviderName: settings.ruleProviderName,
                        blockProviderName: settings.blockRuleProviderName
                    )
                    let activeProfile = discovery.discoverFlClash()?.activeProfilePath.map { URL(fileURLWithPath: $0) }
                    let result = try await patcher.applyAndReload(
                        ruleSets: ruleSets,
                        wgOutboundName: outbound,
                        allowLAN: settings.allowLAN,
                        activeProfileURL: activeProfile,
                        client: client
                    )
                    settings.ruleProviderPath = result.managedRuleFileURL.path
                    settings.blockRuleProviderPath = result.blockRuleFileURL.path
                    recordValidOutboundIfSafe(outbound, for: .flClashController)
                    await persistSettingsSilently()
                    lastErrorMessage = nil
                    showNotice("已完成 FlClash 围栏配置修补与规则热更新")

                case .vergeController:
                    let patcher = ClashVergeConfigPatcher(
                        managedProviderName: settings.ruleProviderName,
                        blockProviderName: settings.blockRuleProviderName
                    )
                    let result = try await patcher.applyAndReload(
                        ruleSets: ruleSets,
                        wgOutboundName: outbound,
                        allowLAN: settings.allowLAN,
                        client: client
                    )
                    repairSucceeded = result.ruleValidation.isValid
                    if result.ruleValidation.isValid {
                        recordValidOutboundIfSafe(outbound, for: .vergeController)
                        await persistSettingsSilently()
                        lastErrorMessage = nil
                        showNotice("已完成 Clash Verge Rev 持久化修补与规则热更新（Merge.yaml + Script.js）")
                    } else {
                        lastErrorMessage = "配置已重载，但置顶规则校验仍存在问题：\(result.ruleValidation.issues.joined(separator: "；"))"
                    }

                case .standaloneCore:
                    isPatchingConfig = false
                    await watchdog.endConfigReload()
                    await trafficCollector?.endReloadSuppression()
                    return false
                }

                // 显式结束重载并开启 6s / 2.5s 重载后冷却抑制窗口（避免异步 Task 竞态）
                await watchdog.endConfigReload()
                await trafficCollector?.endReloadSuppression()
                isPatchingConfig = false

                await watchdog.arm()
                await watchdog.updateSettings(settings)
                await syncWatchdogExpectedRuleCounts()
                await closeConnectionsForApps(apps.filter(\.enabled))
                await refreshProxiesInternal(
                    silent: true,
                    allowCrossClientFallback: false,
                    restartCollectorOnRecover: !isSwitchingClient
                )
                recomputeProtectionEvaluation()
                return repairSucceeded
            } catch {
                await watchdog.endConfigReload()
                await trafficCollector?.endReloadSuppression()
                isPatchingConfig = false
                lastErrorMessage = "一键修复失败：\(error.localizedDescription)"
                return false
            }
        }
    }

    private func applyAutoHealIfNeeded(reasons: [String]) async {
        guard !isAutoHealing, !isPatchingConfig else { return }
        guard settings.masterEnabled, settings.hasConfiguredOutbound, settings.accessMode.isImplemented else { return }
        if !proxiesMap.isEmpty {
            let safety = ClashRuleValidator.validateOutboundSafety(outboundName: settings.wgOutboundName, proxies: proxiesMap)
            guard safety.isValid else { return }
        }
        isAutoHealing = true
        defer { isAutoHealing = false }
        _ = reasons
        _ = await applyOneClickRepair()
    }

    public func currentOverrideSnippet() -> String {
        OverrideSnippetGenerator.generateSnippet(for: settings, ruleSets: buildCurrentRuleSets())
    }

    // MARK: - Rule Generation & Clash Sync

    public func buildCurrentRuleSets() -> GeneratedRuleSets {
        RuleGenerator.generate(
            apps: apps,
            masterEnabled: settings.masterEnabled,
            blockAllManaged: settings.blockAllManaged,
            forceBlockAll: liveVPN.lineDownBlocked || isSmartNodeUnsafeSelection,
            egressProbePath: bundleEnvironment.bundledEgressProbeURL?.path
        )
    }

    private func syncWatchdogExpectedRuleCounts() async {
        let ruleSets = buildCurrentRuleSets()
        let managedExpected = settings.masterEnabled ? ruleSets.managedRules.count : 0
        let blockExpected = settings.masterEnabled && (settings.blockAllManaged || liveVPN.lineDownBlocked || isSmartNodeUnsafeSelection)
            ? ruleSets.blockRules.count
            : 0
        await watchdog.updateExpectedRuleCounts(managed: managedExpected, block: blockExpected)
    }

    private func syncRulesToClash(suppressOfflineError: Bool, verifyAndAutoRepair: Bool = false) async {
        let ruleSets = buildCurrentRuleSets()
        let outbound = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)

        switch settings.accessMode {
        case .flClashController:
            let patcher = FlClashConfigPatcher(
                managedProviderName: settings.ruleProviderName,
                blockProviderName: settings.blockRuleProviderName
            )
            do {
                _ = try patcher.syncRuleFiles(ruleSets: ruleSets, onlyIfChanged: false)
            } catch {
                if !suppressOfflineError {
                    lastErrorMessage = "写入 FlClash 规则集文件失败：\(error.localizedDescription)"
                }
                return
            }

            guard let client = clashClient else { return }
            var updateError: Error?
            var updateSucceeded = false
            do {
                try await client.updateRuleProvider(name: settings.blockRuleProviderName)
                try await client.updateRuleProvider(name: settings.ruleProviderName)
                updateSucceeded = true
            } catch {
                updateError = error
            }

            let isOfflineUpdateError = updateError.map(Self.isOfflineClashError) ?? false
            var autoRepaired = false
            if verifyAndAutoRepair && settings.masterEnabled && !isOfflineUpdateError && (health.coreReachable || updateSucceeded) {
                if let providersResp = try? await client.getRuleProviders() {
                    let providers = providersResp.providers
                    let managedProvider = providers[settings.ruleProviderName]
                    let blockProvider = providers[settings.blockRuleProviderName]
                    let managedMatches = managedProvider != nil
                        && (managedProvider?.ruleCount.map { $0 == ruleSets.managedRules.count } ?? true)
                    let blockMatches = blockProvider != nil
                        && (blockProvider?.ruleCount.map { $0 == ruleSets.blockRules.count } ?? true)

                    if (!managedMatches || !blockMatches) && !outbound.isEmpty {
                        await watchdog.beginConfigReload()
                        do {
                            let activeProfile = discovery.discoverFlClash()?.activeProfilePath.map { URL(fileURLWithPath: $0) }
                            let result = try await patcher.applyAndReload(
                                ruleSets: ruleSets,
                                wgOutboundName: outbound,
                                allowLAN: settings.allowLAN,
                                activeProfileURL: activeProfile,
                                client: client
                            )
                            settings.ruleProviderPath = result.managedRuleFileURL.path
                            settings.blockRuleProviderPath = result.blockRuleFileURL.path
                            await persistSettingsSilently()
                            autoRepaired = true
                        } catch {
                            if !suppressOfflineError && !Self.isOfflineClashError(error) {
                                lastErrorMessage = "自愈重载 FlClash 规则集失败：\(error.localizedDescription)"
                            }
                        }
                        await watchdog.endConfigReload()
                    }
                }
            }

            if !autoRepaired, let updateError, !suppressOfflineError && !Self.isOfflineClashError(updateError) {
                lastErrorMessage = "热更新 FlClash 规则集失败：\(updateError.localizedDescription)"
            }

        case .vergeController:
            guard !outbound.isEmpty else { return }
            let patcher = ClashVergeConfigPatcher(
                managedProviderName: settings.ruleProviderName,
                blockProviderName: settings.blockRuleProviderName
            )
            if let client = clashClient {
                await watchdog.beginConfigReload()
                do {
                    _ = try await patcher.applyAndReload(
                        ruleSets: ruleSets,
                        wgOutboundName: outbound,
                        allowLAN: settings.allowLAN,
                        client: client
                    )
                } catch {
                    if Self.isOfflineClashError(error) {
                        // Clash 离线时静默更新磁盘持久化文件，且保留原有 tun.enable 避免误关 TUN（R3）
                        try? patcher.patchFilesOnDisk(
                            ruleSets: ruleSets,
                            wgOutboundName: outbound,
                            allowLAN: settings.allowLAN,
                            currentTUNEnabled: nil
                        )
                    } else if !suppressOfflineError {
                        lastErrorMessage = "同步 Clash Verge Rev 规则失败：\(error.localizedDescription)"
                    }
                }
                await watchdog.endConfigReload()
            } else {
                // Clash 离线时静默更新磁盘持久化文件，且保留原有 tun.enable 避免误关 TUN（R3）
                try? patcher.patchFilesOnDisk(
                    ruleSets: ruleSets,
                    wgOutboundName: outbound,
                    allowLAN: settings.allowLAN,
                    currentTUNEnabled: nil
                )
            }

        case .standaloneCore:
            break
        }
    }

    private func closeConnectionsForApps(_ targetApps: [ManagedApp]) async {
        guard !targetApps.isEmpty, let client = clashClient else { return }
        guard let snapshot = try? await client.getConnections(),
              let connections = snapshot.connections else {
            return
        }
        let targetIDs = Set(targetApps.map(\.id))
        for conn in connections {
            let procPath = conn.metadata.processPath ?? ""
            let procName = conn.metadata.process ?? ""
            if let matched = TrafficCollector.matchApp(processPath: procPath, processName: procName, apps: targetApps),
               targetIDs.contains(matched.id) {
                try? await client.closeConnection(id: conn.id)
            }
        }
    }

    // MARK: - Guardian Lifecycle (R2 / R4 / R8)

    public func refreshGuardianInstallState() {
        guardianInstallState = guardianInstaller.installationState(bundleEnv: bundleEnvironment)
    }

    public func authorizeGuardian() async {
        guard !isAuthorizingGuardian else { return }
        isAuthorizingGuardian = true
        defer { isAuthorizingGuardian = false }
        lastErrorMessage = nil
        lastSurfacedGuardianErrorMessage = nil

        let installer = guardianInstaller
        let env = bundleEnvironment
        do {
            try await Task.detached(priority: .userInitiated) {
                try installer.installEmbeddedGuardian(from: env)
            }.value

            refreshGuardianInstallState()
            _ = try installer.startDaemonIfInstalled()
            await waitForGuardianSocketAndSync(allowDuringAuthorization: true)
            showNotice("内置围栏守护已授权并启动")
        } catch {
            refreshGuardianInstallState()
            lastErrorMessage = "内置围栏守护授权失败：\(error.localizedDescription)"
        }
    }

    public func updateGuardianBinary() async {
        guard !isAuthorizingGuardian else { return }
        isAuthorizingGuardian = true
        defer { isAuthorizingGuardian = false }
        lastErrorMessage = nil
        lastSurfacedGuardianErrorMessage = nil

        let installer = guardianInstaller
        let ipcClient = guardianIPCClient
        let env = bundleEnvironment
        do {
            guardianStatus = nil
            consecutiveGuardianIPCFailures = 0
            await installer.stopDaemonGracefully(ipcClient: ipcClient, timeoutSeconds: 2.0)

            try await Task.detached(priority: .userInitiated) {
                try installer.installEmbeddedGuardian(from: env)
            }.value

            refreshGuardianInstallState()
            guard guardianInstallState != .updateRequired else {
                if installer.isInstalled() {
                    _ = try? installer.startDaemonIfInstalled()
                    await waitForGuardianSocketAndSync(allowDuringAuthorization: true)
                }
                lastErrorMessage = "更新后内置围栏守护二进制校验哈希仍与当前应用包不一致，请确认应用位置后重试授权。"
                return
            }

            _ = try installer.startDaemonIfInstalled()
            await waitForGuardianSocketAndSync(allowDuringAuthorization: true)
            showNotice("已更新内置围栏守护二进制并重新启动")
        } catch {
            lastErrorMessage = "更新内置围栏守护失败：\(error.localizedDescription)"
            refreshGuardianInstallState()
            if installer.isInstalled() {
                _ = try? installer.startDaemonIfInstalled()
                await waitForGuardianSocketAndSync(allowDuringAuthorization: true)
            }
        }
    }

    public func revokeGuardianAuthorization() async {
        guard !isAuthorizingGuardian else { return }
        isAuthorizingGuardian = true
        defer { isAuthorizingGuardian = false }

        let installer = guardianInstaller
        let ipcClient = guardianIPCClient
        do {
            try await Task.detached(priority: .userInitiated) {
                try await installer.revokeAuthorization(ipcClient: ipcClient)
            }.value

            consecutiveGuardianIPCFailures = 0
            guardianStatus = nil
            surfaceGuardianLastErrorIfNeeded()
            refreshGuardianInstallState()
            recomputeProtectionEvaluation()
            showNotice("已撤销内置围栏守护授权并清理全部特权文件")
        } catch {
            lastErrorMessage = "撤销内置围栏守护授权失败：\(error.localizedDescription)"
        }
    }

    private func waitForGuardianSocketAndSync(allowDuringAuthorization: Bool = false) async {
        _ = await guardianInstaller.waitForSocketReady(timeoutSeconds: 2.5)
        for _ in 0..<10 {
            if Task.isCancelled {
                return
            }
            if await syncGuardianNow(forceFlushDNS: false, allowDuringAuthorization: allowDuringAuthorization) {
                return
            }
            try? await Task.sleep(nanoseconds: 200_000_000)
        }
    }

    // MARK: - Zero-Leak Transition Barrier & Smart Switching (v1.5 / K7)

    private func withTransitionBarrier<T>(_ operation: () async -> T) async -> T {
        transitionBlockingCount += 1
        let becameActive = !isTransitionBlocking
        isTransitionBlocking = true
        if becameActive {
            await syncGuardianNow(forceFlushDNS: false)
        }

        let result = await operation()

        transitionBlockingCount = max(0, transitionBlockingCount - 1)
        if transitionBlockingCount == 0 {
            isTransitionBlocking = false
            _ = await watchdog.pollOnce(forceDelayProbe: false)
            await syncGuardianNow(forceFlushDNS: true)
            recomputeProtectionEvaluation()
        }
        return result
    }

    private func rememberedOutbound(for mode: AccessMode) -> String? {
        guard let raw = settings.outboundByClient[mode.rawValue]?.trimmingCharacters(in: .whitespacesAndNewlines),
              !raw.isEmpty else {
            return nil
        }
        return raw
    }

    private func recordValidOutboundIfSafe(_ name: String, for mode: AccessMode, in proxies: [String: ClashProxyInfo]? = nil) {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        if let proxies, !proxies.isEmpty {
            guard ClashRuleValidator.validateOutboundSafety(outboundName: trimmed, proxies: proxies).isValid else {
                return
            }
        } else if !proxiesMap.isEmpty {
            guard ClashRuleValidator.validateOutboundSafety(outboundName: trimmed, proxies: proxiesMap).isValid else {
                return
            }
        } else if ClashProxyInfo.builtInNonProxyNames.contains(trimmed.uppercased()) {
            return
        }
        settings.outboundByClient[mode.rawValue] = trimmed
    }

    @discardableResult
    public func syncGuardianNow(
        forceFlushDNS: Bool = false,
        allowDuringAuthorization: Bool = false
    ) async -> Bool {
        if isAuthorizingGuardian && !allowDuringAuthorization {
            return false
        }
        refreshGuardianInstallState()
        guard guardianInstaller.isInstalled() else {
            consecutiveGuardianIPCFailures = 0
            guardianStatus = nil
            surfaceGuardianLastErrorIfNeeded()
            recomputeProtectionEvaluation()
            return false
        }

        if guardianInstaller.runningChildPID() == nil {
            if (try? guardianInstaller.startDaemonIfInstalled()) != nil {
                await waitForGuardianDaemonSocket(timeoutSeconds: 2.0)
            }
        }

        let effectiveMaster = settings.masterEnabled && settings.onCoreDown == .blockNetwork
        let transitionActive = isTransitionBlocking
        let rawVPNHealthy = health.isVPNActive && health.isRuleMode
        let lineBlocked = liveVPN.lineDownBlocked || isSmartNodeUnsafeSelection
        let fullyHealthyRules = health.rulesValid
            && health.outboundSafety.isValid
            && !lineBlocked
            && !transitionActive

        let config = GuardianConfig(
            masterEnabled: effectiveMaster,
            allowLAN: settings.allowLAN,
            apps: apps.map { GuardianAppEntry(from: $0) },
            vpnHealthy: rawVPNHealthy && !transitionActive,
            clashAPIURL: settings.clashAPIURL,
            expectedRuleProvidersHealthy: fullyHealthyRules,
            flushDNSNonce: flushDNSNonce,
            transitionBlocking: transitionActive
        )

        do {
            let status = try await syncGuardianConfigWithRetry(config)
            consecutiveGuardianIPCFailures = 0
            guardianStatus = status
            lastSyncedGuardianVPNHealthy = rawVPNHealthy
            lastSyncedGuardianRulesValid = health.rulesValid
            lastSyncedGuardianOutboundValid = health.outboundSafety.isValid
            lastSyncedGuardianLineDownBlocked = lineBlocked
            lastSyncedGuardianTransitionBlocking = transitionActive
            if forceFlushDNS {
                if let flushedStatus = try? await guardianIPCClient.flushDNS() {
                    guardianStatus = flushedStatus
                }
            }
            surfaceGuardianLastErrorIfNeeded()
            recomputeProtectionEvaluation()
            return true
        } catch {
            consecutiveGuardianIPCFailures += 1
            guardianStatus = nil
            surfaceGuardianLastErrorIfNeeded()
            recomputeProtectionEvaluation()
            return false
        }
    }

    private func syncGuardianConfigWithRetry(_ config: GuardianConfig) async throws -> GuardianStatus {
        do {
            return try await guardianIPCClient.syncConfig(config)
        } catch {
            if guardianInstaller.runningChildPID() == nil {
                if (try? guardianInstaller.startDaemonIfInstalled()) != nil {
                    await waitForGuardianDaemonSocket(timeoutSeconds: 1.5)
                }
            } else {
                try? await Task.sleep(nanoseconds: 250_000_000)
            }
            return try await guardianIPCClient.syncConfig(config)
        }
    }

    private func waitForGuardianDaemonSocket(timeoutSeconds: TimeInterval) async {
        let deadline = Date().addingTimeInterval(max(0, timeoutSeconds))
        while !FileManager.default.fileExists(atPath: RouteGuardPaths.daemonSocketPath) {
            if Date() >= deadline || Task.isCancelled {
                break
            }
            try? await Task.sleep(nanoseconds: 80_000_000)
        }
    }

    private func surfaceGuardianLastErrorIfNeeded() {
        let effectiveMaster = settings.masterEnabled && settings.onCoreDown == .blockNetwork
        let protectionNeedsGuardian = effectiveMaster && (
            isTransitionBlocking
                || !health.isVPNActive
                || !health.isRuleMode
                || !health.rulesValid
                || !health.outboundSafety.isValid
                || liveVPN.lineDownBlocked
                || isSmartNodeUnsafeSelection
        )
        let daemonError = guardianStatus?.lastError?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if protectionNeedsGuardian, !daemonError.isEmpty, guardianStatus?.state != .blocking {
            let formatted = "内置断网守护异常：\(daemonError)"
            let currentIsEmpty = lastErrorMessage?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ?? true
            if currentIsEmpty || lastErrorMessage == lastSurfacedGuardianErrorMessage {
                if lastErrorMessage != formatted {
                    lastErrorMessage = formatted
                }
                lastSurfacedGuardianErrorMessage = formatted
            }
        } else if let surfaced = lastSurfacedGuardianErrorMessage, lastErrorMessage == surfaced {
            lastErrorMessage = nil
            lastSurfacedGuardianErrorMessage = nil
        }
    }

    private func startGuardianSyncLoop() {
        guardianSyncTask?.cancel()
        guardianSyncTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if self.isAuthorizingGuardian {
                    try? await Task.sleep(nanoseconds: 500_000_000)
                    continue
                }
                if self.guardianInstaller.isInstalled() {
                    if let status = try? await self.guardianIPCClient.fetchStatus() {
                        self.consecutiveGuardianIPCFailures = 0
                        if !Self.guardianStatusEquivalentIgnoringTimestamp(self.guardianStatus, status) {
                            self.guardianStatus = status
                            self.surfaceGuardianLastErrorIfNeeded()
                            self.recomputeProtectionEvaluation()
                        } else {
                            self.surfaceGuardianLastErrorIfNeeded()
                        }
                    } else {
                        self.consecutiveGuardianIPCFailures += 1
                        if self.consecutiveGuardianIPCFailures >= 2
                            || self.guardianStatus == nil
                            || self.guardianInstaller.runningChildPID() == nil {
                            _ = await self.syncGuardianNow(forceFlushDNS: false)
                        }
                    }
                } else {
                    self.consecutiveGuardianIPCFailures = 0
                    if self.guardianStatus != nil {
                        self.guardianStatus = nil
                        self.surfaceGuardianLastErrorIfNeeded()
                        self.recomputeProtectionEvaluation()
                    }
                }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    // MARK: - Watchdog, Traffic, Bypass & Egress Probe

    private func configureAndStartWatchdog() async {
        await watchdog.updateSettings(settings)
        await watchdog.updateClient(clashClient)
        if settings.hasConfiguredOutbound {
            await watchdog.arm()
        }

        await watchdog.setHandlers(
            onHealthUpdated: { [weak self] newHealth, snapshot in
                await self?.handleWatchdogHealthUpdate(newHealth, snapshot: snapshot)
            },
            onBlockStateChanged: { [weak self] blocked, reason in
                await self?.handleWatchdogBlockStateChanged(blocked: blocked, reason: reason)
            },
            onAutoHealNeeded: { [weak self] reasons in
                Task { @MainActor [weak self] in
                    await self?.applyAutoHealIfNeeded(reasons: reasons)
                }
            },
            onAlert: { [weak self] type, detail in
                await self?.recordAlert(type: type, appID: nil, detail: detail)
            },
            onProxiesUpdated: { [weak self] proxies in
                Task { @MainActor [weak self] in
                    await self?.handleLiveProxiesUpdated(proxies)
                }
            },
            onRunningClientSwitchDetected: { [weak self] newMode in
                Task { @MainActor [weak self] in
                    await self?.handleRunningClientSwitchDetected(newMode)
                }
            }
        )
        await syncWatchdogExpectedRuleCounts()
        await watchdog.start()
    }

    private func handleRunningClientSwitchDetected(_ newMode: AccessMode) async {
        guard !isSwitchingClient else { return }
        guard newMode != settings.accessMode, newMode.isImplemented else { return }

        isSwitchingClient = true
        defer { isSwitchingClient = false }

        let oldClientStillRunning = runningClientModes().contains(settings.accessMode)
        let candidates = discovery.discoverCandidates(for: newMode)
        guard let reachable = await probeFirstReachableClient(candidates: candidates) else {
            return
        }
        if oldClientStillRunning {
            let targetConfig = try? await reachable.client.getConfig()
            guard targetConfig?.tun?.enable == true else {
                return
            }
        }
        guard newMode != settings.accessMode else { return }

        await withTransitionBarrier {
            await trafficCollector?.stopPolling()
            await trafficCollector?.resetState()
            await trafficCollector?.beginReloadSuppression()
            liveConnections = []
            perAppActiveCounts = [:]
            offRouteAppIDs = []

            let oldMode = settings.accessMode
            if health.outboundSafety.isValid {
                recordValidOutboundIfSafe(settings.wgOutboundName, for: oldMode)
            }

            discoveryResults = discovery.discoverAll()
            lastDiscovery = reachable.result
            settings.accessMode = newMode
            settings.clashAPIURL = reachable.result.apiURL
            if !hasManualSecretStored {
                discoveredSecret = reachable.result.secret
            }
            syncRuleProviderPaths(for: newMode)

            proxiesMap = reachable.proxies
            availableProxies = Self.sortProxies(Array(reachable.proxies.values))
            isSmartNodeUnsafeSelection = false
            smartNodeUnsafeReason = nil

            let remembered = rememberedOutbound(for: newMode)
            if let remembered {
                settings.wgOutboundName = remembered
            }

            clashClient = reachable.client
            await persistSettings()
            await watchdog.updateSettings(settings)
            await watchdog.updateClient(reachable.client)

            let resolution = SmartOutboundResolver.resolve(
                currentOutbound: settings.wgOutboundName,
                rememberedOutbound: remembered,
                proxies: reachable.proxies,
                autoFollowActiveNode: settings.autoFollowActiveNode
            )
            await applyResolvedOutboundAfterClientSwitch(
                resolution,
                targetMode: newMode,
                showAutoSwitchNotice: true
            )

            await trafficCollector?.beginReloadSuppression()
            await restartTrafficCollector()
            await trafficCollector?.endReloadSuppression()
        }
    }

    private func probeFirstReachableClient(
        candidates: [ClashDiscoveryResult]
    ) async -> (result: ClashDiscoveryResult, client: ClashAPIClient, proxies: [String: ClashProxyInfo])? {
        var seenURLs = Set<String>()
        for candidate in candidates {
            guard seenURLs.insert(candidate.apiURL).inserted else { continue }
            let effectiveSecret = hasManualSecretStored ? resolvedClashSecret() : candidate.secret
            guard let candidateClient = try? ClashAPIClient(urlString: candidate.apiURL, secret: effectiveSecret) else {
                continue
            }
            if let proxies = try? await fetchMergedProxies(using: candidateClient) {
                return (candidate, candidateClient, proxies)
            }
        }
        return nil
    }

    private func applyResolvedOutboundAfterClientSwitch(
        _ resolution: OutboundResolutionResult,
        targetMode: AccessMode,
        showAutoSwitchNotice: Bool
    ) async {
        switch resolution {
        case .keepCurrent(let resolvedName, _), .switchTo(let resolvedName, _, _, _):
            isSmartNodeUnsafeSelection = false
            smartNodeUnsafeReason = nil
            settings.wgOutboundName = resolvedName
            settings.outboundByClient[targetMode.rawValue] = resolvedName
            await persistSettings()
            await watchdog.updateSettings(settings)
            await watchdog.arm()

            let repaired = await applyOneClickRepair()
            if !repaired {
                await syncRulesToClash(suppressOfflineError: true)
                await syncWatchdogExpectedRuleCounts()
            }
            await closeConnectionsForApps(apps.filter(\.enabled))
            lastErrorMessage = nil
            if showAutoSwitchNotice {
                showNotice("已自动识别并切换至 \(targetMode.displayName)（节点：\(resolvedName)）")
            }

        case .unsafeActiveSelection(let name, let type, let reason):
            await engageFailClosedUnsafeSelection(
                name: name,
                type: type,
                reason: reason,
                noticePrefix: "已切换至 \(targetMode.displayName)，检测到当前切至 \(name)（\(type)），围栏已自动封闭防直连泄漏"
            )

        case .unavailable(let reason):
            isSmartNodeUnsafeSelection = false
            smartNodeUnsafeReason = nil
            await persistSettings()
            await watchdog.updateSettings(settings)
            await syncRulesToClash(suppressOfflineError: true)
            await syncWatchdogExpectedRuleCounts()
            await closeConnectionsForApps(apps.filter(\.enabled))
            await syncGuardianNow(forceFlushDNS: false)
            recomputeProtectionEvaluation()
            lastErrorMessage = "已切换至 \(targetMode.displayName)，但未找到可用独立代理节点（\(reason)），围栏已保持封闭"
        }
    }

    private func handleLiveProxiesUpdated(_ proxies: [String: ClashProxyInfo]) async {
        if proxiesMap != proxies {
            proxiesMap = proxies
            let sorted = Self.sortProxies(Array(proxies.values))
            if availableProxies != sorted {
                availableProxies = sorted
            }
        }

        let currentOutbound = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        if !currentOutbound.isEmpty {
            let previousRemembered = settings.outboundByClient[settings.accessMode.rawValue]
            recordValidOutboundIfSafe(currentOutbound, for: settings.accessMode, in: proxies)
            if settings.outboundByClient[settings.accessMode.rawValue] != previousRemembered {
                await persistSettingsSilently()
            }
        }

        guard !isSwitchingClient else { return }

        let resolution = SmartOutboundResolver.resolve(
            currentOutbound: settings.wgOutboundName,
            rememberedOutbound: rememberedOutbound(for: settings.accessMode),
            proxies: proxies,
            autoFollowActiveNode: settings.autoFollowActiveNode
        )

        switch resolution {
        case .keepCurrent:
            if isSmartNodeUnsafeSelection {
                isSmartNodeUnsafeSelection = false
                smartNodeUnsafeReason = nil
                lastErrorMessage = nil
                await trafficCollector?.beginReloadSuppression()
                await syncRulesToClash(suppressOfflineError: true)
                await syncWatchdogExpectedRuleCounts()
                await syncGuardianNow(forceFlushDNS: true)
                await trafficCollector?.endReloadSuppression()
                recomputeProtectionEvaluation()
                showNotice("代理节点已恢复合规（\(settings.wgOutboundName)），围栏已解除封闭")
            }

        case .switchTo(let newName, let newType, _, _):
            guard !isSwitchingOutbound, !isPatchingConfig else { return }
            await applySmartOutboundSwitch(
                newName: newName,
                detail: "已自动识别新代理节点：\(newName)（\(newType)）"
            )

        case .unsafeActiveSelection(let name, let type, let reason):
            await engageFailClosedUnsafeSelection(
                name: name,
                type: type,
                reason: reason,
                noticePrefix: "检测到 Clash 当前切至 \(name)（\(type)），围栏已自动封闭防直连泄漏"
            )

        case .unavailable:
            if isSmartNodeUnsafeSelection {
                isSmartNodeUnsafeSelection = false
                smartNodeUnsafeReason = nil
                await syncWatchdogExpectedRuleCounts()
            }
            await syncGuardianNow(forceFlushDNS: false)
            recomputeProtectionEvaluation()
        }
    }

    private func applySmartOutboundSwitch(newName: String, detail: String) async {
        guard !isSwitchingOutbound, !isPatchingConfig else { return }
        isSwitchingOutbound = true
        defer { isSwitchingOutbound = false }

        await withTransitionBarrier {
            isSmartNodeUnsafeSelection = false
            smartNodeUnsafeReason = nil
            settings.wgOutboundName = newName
            settings.outboundByClient[settings.accessMode.rawValue] = newName
            await persistSettings()
            await watchdog.updateSettings(settings)
            await watchdog.arm()

            let repaired = await applyOneClickRepair()
            if !repaired {
                await syncRulesToClash(suppressOfflineError: true)
                await syncWatchdogExpectedRuleCounts()
            }
            await closeConnectionsForApps(apps.filter(\.enabled))
        }
        lastErrorMessage = nil
        showNotice(detail)
    }

    private func engageFailClosedUnsafeSelection(
        name: String,
        type: String,
        reason: String,
        noticePrefix: String
    ) async {
        if isSmartNodeUnsafeSelection && smartNodeUnsafeReason == reason {
            await syncGuardianNow(forceFlushDNS: false)
            recomputeProtectionEvaluation()
            return
        }
        isSmartNodeUnsafeSelection = true
        smartNodeUnsafeReason = reason
        await persistSettingsSilently()
        await watchdog.updateSettings(settings)
        guard settings.masterEnabled else {
            await syncWatchdogExpectedRuleCounts()
            recomputeProtectionEvaluation()
            return
        }
        await trafficCollector?.beginReloadSuppression()
        await syncRulesToClash(suppressOfflineError: true)
        await syncWatchdogExpectedRuleCounts()
        await closeConnectionsForApps(apps.filter(\.enabled))
        await syncGuardianNow(forceFlushDNS: true)
        await trafficCollector?.endReloadSuppression()
        recomputeProtectionEvaluation()
        showNotice(noticePrefix)
    }

    private func handleWatchdogHealthUpdate(_ newHealth: HealthStatus, snapshot: LiveVPNStatus) async {
        let wasVPNActive = self.health.isVPNActive
        let wasFullyProtected = self.health.isFullyProtected
        let now = newHealth.checkedAt
        let healthChanged = !Self.healthEquivalentIgnoringTimestamp(self.health, newHealth)
        let snapshotChanged = !Self.liveVPNEquivalentIgnoringTimestamp(self.liveVPN, snapshot)
        let shouldRefreshTimestamp = now.timeIntervalSince(lastHealthPublishAt) >= 5.0

        if healthChanged || snapshotChanged || shouldRefreshTimestamp {
            self.health = newHealth
            self.liveVPN = snapshot
            self.lastHealthPublishAt = now
            recomputeProtectionEvaluation()
        }

        // 若控制口探测失败，定期重读当前接入模式的最新端点（如 Verge Service <-> Sidecar Socket 切换）与轮换 secret，避免长期失联或 401
        if !newHealth.coreReachable && !isPatchingConfig {
            if now.timeIntervalSince(lastSecretRefreshAttemptAt) >= 2.0 {
                lastSecretRefreshAttemptAt = now
                let candidates = discovery.discoverCandidates(for: settings.accessMode)
                if let primary = candidates.first {
                    let currentURL = settings.clashAPIURL.trimmingCharacters(in: .whitespacesAndNewlines)
                    let shouldSwitchEndpoint = primary.apiURL != currentURL
                        && (primary.isServiceMode
                            || Self.isExistingUnixSocketURL(primary.apiURL)
                            || (currentURL.hasPrefix("unix://") && !Self.isExistingUnixSocketURL(currentURL)))
                    let secretChanged = !hasManualSecretStored && primary.secret != discoveredSecret

                    if shouldSwitchEndpoint || secretChanged {
                        lastDiscovery = primary
                        if shouldSwitchEndpoint {
                            settings.clashAPIURL = primary.apiURL
                            await persistSettingsSilently()
                            await watchdog.updateSettings(settings)
                        }
                        if !hasManualSecretStored {
                            discoveredSecret = primary.secret
                        }
                        rebuildClashClient()
                        await watchdog.updateClient(clashClient)
                        await restartTrafficCollector()
                    }
                }
            }
        }

        let vpnJustTurnedOn = !wasVPNActive && newHealth.isVPNActive
        let vpnJustTurnedOff = wasVPNActive && !newHealth.isVPNActive
        let becameFullyProtected = !wasFullyProtected && newHealth.isFullyProtected

        var calledSyncGuardian = false
        if settings.masterEnabled {
            if vpnJustTurnedOn {
                await closeConnectionsForApps(apps.filter(\.enabled))
                calledSyncGuardian = true
                _ = await syncGuardianNow(forceFlushDNS: newHealth.isFullyProtected)
                if (!newHealth.rulesValid || !newHealth.isRuleMode)
                    && !isPatchingConfig && !isAutoHealing && !isTransitionBlocking {
                    var reasons = newHealth.ruleValidationIssues
                    if !newHealth.isRuleMode {
                        reasons.append("Clash 当前模式为 \(newHealth.mode.isEmpty ? "未知" : newHealth.mode)（非 Rule 模式）")
                    }
                    let capturedReasons = reasons
                    Task { @MainActor [weak self] in
                        await self?.applyAutoHealIfNeeded(reasons: capturedReasons)
                    }
                }
            } else if vpnJustTurnedOff {
                calledSyncGuardian = true
                _ = await syncGuardianNow(forceFlushDNS: true)
            } else if becameFullyProtected {
                await closeConnectionsForApps(apps.filter(\.enabled))
                calledSyncGuardian = true
                _ = await syncGuardianNow(forceFlushDNS: true)
            }
        }

        let currentVPNHealthy = newHealth.isVPNActive && newHealth.isRuleMode
        let currentOutboundValid = newHealth.outboundSafety.isValid
        let currentLineBlocked = snapshot.lineDownBlocked || isSmartNodeUnsafeSelection
        let currentTransitionBlocking = isTransitionBlocking

        if !calledSyncGuardian && (
            lastSyncedGuardianVPNHealthy != currentVPNHealthy
                || lastSyncedGuardianRulesValid != newHealth.rulesValid
                || lastSyncedGuardianOutboundValid != currentOutboundValid
                || lastSyncedGuardianLineDownBlocked != currentLineBlocked
                || lastSyncedGuardianTransitionBlocking != currentTransitionBlocking
        ) {
            _ = await syncGuardianNow(forceFlushDNS: false)
        }
    }

    private func handleWatchdogBlockStateChanged(blocked: Bool, reason: String?) async {
        liveVPN.lineDownBlocked = blocked
        liveVPN.lineDownReason = reason
        await trafficCollector?.beginReloadSuppression()
        if blocked {
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: settings.masterEnabled)
            await syncWatchdogExpectedRuleCounts()
            await closeConnectionsForApps(apps.filter(\.enabled))
        } else {
            await syncWatchdogExpectedRuleCounts()
            await syncRulesToClash(suppressOfflineError: true, verifyAndAutoRepair: settings.masterEnabled)
            await closeConnectionsForApps(apps.filter(\.enabled))
            flushDNSNonce += 1
        }
        _ = await syncGuardianNow(forceFlushDNS: !blocked)
        await trafficCollector?.endReloadSuppression()
        recomputeProtectionEvaluation()
    }

    private func restartTrafficCollector() async {
        guard let collector = trafficCollector else { return }
        await collector.stopPolling()
        guard let client = clashClient else {
            liveConnections = []
            perAppActiveCounts = [:]
            offRouteAppIDs = []
            return
        }

        await collector.startPolling(
            client: client,
            intervalSeconds: 1.0,
            contextProvider: { [weak self] in
                await MainActor.run {
                    guard let self else {
                        return TrafficPollingContext(apps: [], settings: AppSettings(), isForceBlocking: false)
                    }
                    return TrafficPollingContext(
                        apps: self.apps,
                        settings: self.settings,
                        isForceBlocking: self.liveVPN.lineDownBlocked
                    )
                }
            },
            onSnapshot: { [weak self] result in
                await self?.handleTrafficSnapshot(result)
            },
            onError: { [weak self] _ in
                await MainActor.run {
                    guard let self else { return }
                    if !self.liveConnections.isEmpty || !self.perAppActiveCounts.isEmpty {
                        self.liveConnections = []
                        self.perAppActiveCounts = [:]
                        self.offRouteAppIDs = []
                        self.recomputeProtectionEvaluation()
                    }
                }
            }
        )
    }

    private func handleTrafficSnapshot(_ result: TrafficSnapshotResult) async {
        if self.liveConnections != result.liveConnections {
            self.liveConnections = result.liveConnections
        }
        if self.perAppActiveCounts != result.perAppActiveCounts {
            self.perAppActiveCounts = result.perAppActiveCounts
        }
        if self.offRouteAppIDs != result.offRouteAppIDs {
            self.offRouteAppIDs = result.offRouteAppIDs
        }

        if !result.emittedAlerts.isEmpty {
            self.alerts.insert(contentsOf: result.emittedAlerts.reversed(), at: 0)
            if self.alerts.count > 200 {
                self.alerts = Array(self.alerts.prefix(200))
            }
            if let first = result.emittedAlerts.first {
                await sendLazyNotification(title: "RouteFence 出站偏离告警", body: first.detail)
            }
        }

        let now = Date()
        if now.timeIntervalSince(lastTodaySummaryRefreshAt) >= 2.5 {
            lastTodaySummaryRefreshAt = now
            await refreshTodaySummaries()
            if selectedTab == .stats {
                await refreshStats(for: selectedStatsRange)
            }
        }

        recomputeProtectionEvaluation()
    }

    private func startBypassPeriodicScan() async {
        await bypassInspector.startPeriodicScan(
            intervalSeconds: BypassInspector.defaultScanIntervalSeconds,
            database: database,
            contextProvider: { [weak self] in
                await MainActor.run {
                    guard let self else {
                        return BypassScanContext(apps: [], tunAddresses: [], clashAPIURL: "")
                    }
                    // K2：在 @MainActor 上显式构造不可变值类型快照再跨并发边界
                    let tunAddressesSnapshot = Array(self.health.tunAddresses.map { String($0) })
                    let appsSnapshot = self.apps
                    let apiURLSnapshot = self.settings.clashAPIURL
                    return BypassScanContext(
                        apps: appsSnapshot,
                        tunAddresses: tunAddressesSnapshot,
                        clashAPIURL: apiURLSnapshot
                    )
                }
            },
            onResult: { [weak self] result in
                await self?.handleBypassScanResult(result)
            }
        )
    }

    public func runBypassScanNow() async {
        guard !isScanningBypass else { return }
        isScanningBypass = true
        defer { isScanningBypass = false }

        // K2：显式值拷贝快照
        let tunAddressesSnapshot = Array(health.tunAddresses.map { String($0) })
        let appsSnapshot = apps
        let apiURLSnapshot = settings.clashAPIURL
        let result = await bypassInspector.scan(
            apps: appsSnapshot,
            tunAddresses: tunAddressesSnapshot,
            clashAPIURL: apiURLSnapshot,
            database: database
        )
        await handleBypassScanResult(result)
    }

    private func handleBypassScanResult(_ result: BypassScanResult) async {
        bypassFindings = result.findings
        lastBypassScanAt = result.scannedAt
        if !result.emittedAlerts.isEmpty {
            alerts.insert(contentsOf: result.emittedAlerts.reversed(), at: 0)
            if alerts.count > 200 {
                alerts = Array(alerts.prefix(200))
            }
            if let first = result.emittedAlerts.first {
                await sendLazyNotification(title: "RouteFence 疑似旁路直连", body: first.detail)
            }
        }
        recomputeProtectionEvaluation()
    }

    public func runEgressProbe() async {
        guard !isProbingEgress else { return }
        isProbingEgress = true
        defer { isProbingEgress = false }

        let expected = settings.expectedEgressIP.trimmingCharacters(in: .whitespacesAndNewlines)
        let result = await egressProbeRunner.runProbe(
            expectedEgressIP: expected,
            database: database
        )
        lastProbeResult = result
        await refreshAlerts()
    }

    // MARK: - Stats & Alerts Queries

    public func refreshTodaySummaries() async {
        guard let database else { return }
        var map: [String: TrafficSummary] = [:]
        for app in apps {
            if let summary = try? await database.trafficSummary(appID: app.id, range: .today) {
                map[app.id] = summary
            }
        }
        if todayAppSummaries != map {
            todayAppSummaries = map
        }
    }

    public func refreshStats(for range: StatsRange) async {
        selectedStatsRange = range
        guard let database else { return }

        let now = Date()
        if let global = try? await database.trafficSummary(appID: nil, range: range, now: now) {
            globalStatsSummary = global
        }

        var perApp: [String: TrafficSummary] = [:]
        for app in apps {
            if let summary = try? await database.trafficSummary(appID: app.id, range: range, now: now) {
                perApp[app.id] = summary
            }
        }
        perAppStatsSummaries = perApp

        if range == .today {
            let startOfToday = Calendar.current.startOfDay(for: now)
            statsHourlyBuckets = (try? await database.hourlyBuckets(appID: nil, since: startOfToday, until: now)) ?? []
            statsDailyBuckets = []
        } else {
            statsHourlyBuckets = []
            statsDailyBuckets = (try? await database.dailyBuckets(appID: nil, range: range, now: now)) ?? []
        }
    }

    public func loadAppDetailMetrics(appID: String, range: StatsRange) async -> AppDetailMetrics {
        guard let database else { return AppDetailMetrics() }
        let now = Date()
        let summary = (try? await database.trafficSummary(appID: appID, range: range, now: now)) ?? TrafficSummary(appID: appID)
        let topHosts = (try? await database.topHosts(appID: appID, range: range, limit: 10, now: now)) ?? []

        if range == .today {
            let startOfToday = Calendar.current.startOfDay(for: now)
            let hourly = (try? await database.hourlyBuckets(appID: appID, since: startOfToday, until: now)) ?? []
            return AppDetailMetrics(summary: summary, hourlyBuckets: hourly, dailyBuckets: [], topHosts: topHosts)
        } else {
            let daily = (try? await database.dailyBuckets(appID: appID, range: range, now: now)) ?? []
            return AppDetailMetrics(summary: summary, hourlyBuckets: [], dailyBuckets: daily, topHosts: topHosts)
        }
    }

    public func clearTrafficStats() async {
        guard let database else { return }
        do {
            try await database.clearTrafficStats()
            todayAppSummaries = [:]
            perAppStatsSummaries = [:]
            globalStatsSummary = TrafficSummary()
            statsHourlyBuckets = []
            statsDailyBuckets = []
            showNotice("已清空全部历史流量统计")
        } catch {
            lastErrorMessage = "清空流量统计失败：\(error.localizedDescription)"
        }
    }

    public func refreshAlerts() async {
        guard let database else { return }
        if let fetched = try? await database.recentAlerts(limit: 150) {
            alerts = fetched
        }
    }

    public func clearAlerts() async {
        guard let database else { return }
        do {
            try await database.clearAlerts()
            alerts = []
            bypassFindings = []
            recomputeProtectionEvaluation()
            showNotice("已清空历史告警")
        } catch {
            lastErrorMessage = "清空告警失败：\(error.localizedDescription)"
        }
    }

    private func recordAlert(type: AlertType, appID: String?, detail: String) async {
        let record = AlertRecord(timestamp: Date(), appID: appID, type: type, detail: detail)
        if let database, let persisted = try? await database.insertAlert(record) {
            alerts.insert(persisted, at: 0)
        } else {
            alerts.insert(record, at: 0)
        }
        if alerts.count > 200 {
            alerts = Array(alerts.prefix(200))
        }
        if type == .outboundFallback || type == .coreDown || type == .ruleMissing {
            await sendLazyNotification(title: "RouteFence \(type.displayName)", body: detail)
        }
    }

    // MARK: - Protection Badges & Evaluation

    public func recomputeProtectionEvaluation() {
        surfaceGuardianLastErrorIfNeeded()
        let hasAnyAnomaly = !offRouteAppIDs.isEmpty || !bypassFindings.isEmpty
        var next = ProtectionEvaluator.evaluate(
            settings: settings,
            health: health,
            guardianStatus: guardianStatus,
            consecutiveCoreFailures: liveVPN.consecutiveCoreFailures,
            lineDownBlocked: liveVPN.lineDownBlocked || isSmartNodeUnsafeSelection,
            hasOffRouteOrBypassAlert: hasAnyAnomaly
        )
        if isSmartNodeUnsafeSelection, let reason = smartNodeUnsafeReason, case .lineDownBlocked = next.state {
            next.state = .lineDownBlocked(reason: reason)
            next.detail = reason
        }
        if next != protectionEvaluation {
            protectionEvaluation = next
        }
    }

    private static func healthEquivalentIgnoringTimestamp(_ lhs: HealthStatus, _ rhs: HealthStatus) -> Bool {
        var normalizedLHS = lhs
        normalizedLHS.checkedAt = rhs.checkedAt
        return normalizedLHS == rhs
    }

    private static func liveVPNEquivalentIgnoringTimestamp(_ lhs: LiveVPNStatus, _ rhs: LiveVPNStatus) -> Bool {
        var normalizedLHS = lhs
        normalizedLHS.checkedAt = rhs.checkedAt
        return normalizedLHS == rhs
    }

    private static func guardianStatusEquivalentIgnoringTimestamp(_ lhs: GuardianStatus?, _ rhs: GuardianStatus) -> Bool {
        guard var normalizedLHS = lhs else { return false }
        normalizedLHS.updatedAt = rhs.updatedAt
        return normalizedLHS == rhs
    }

    public func badge(for app: ManagedApp) -> AppProtectionBadge {
        let hasAppAnomaly = offRouteAppIDs.contains(app.id) || bypassFindings.contains(where: { $0.appID == app.id })
        return ProtectionEvaluator.appBadge(
            for: app,
            protectionState: protectionEvaluation.state,
            settings: settings,
            hasAppAnomaly: hasAppAnomaly
        )
    }

    public var menuBarSummaryHeadline: String {
        switch protectionEvaluation.state {
        case .normal:
            return protectionEvaluation.warnings.isEmpty ? "专线运行正常" : "专线运行正常（有告警）"
        case .paused:
            return "围栏已暂停"
        case .lineManuallyClosed:
            return "专属线路已关"
        case .lineDownBlocked:
            return "出站不合规 · 围栏封闭中"
        case .vpnOfflineGuardianBlocking:
            return "VPN 已关 · 围栏封闭中"
        case .vpnActiveRulesInvalid(_, let guardianBlocking):
            return guardianBlocking ? "VPN 已开 · 规则未生效（围栏封闭中）" : "VPN 已开 · 规则未生效"
        case .protectionFailed:
            return "保护失效"
        }
    }

    // MARK: - Helpers

    public func showNotice(_ message: String) {
        bannerNotice = message
        noticeDismissTask?.cancel()
        noticeDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            guard !Task.isCancelled else { return }
            if self?.bannerNotice == message {
                self?.bannerNotice = nil
            }
        }
    }

    private func persistSettings() async {
        guard let database else { return }
        do {
            try await database.saveSettings(settings)
        } catch {
            lastErrorMessage = "保存设置失败：\(error.localizedDescription)"
        }
    }

    private func persistSettingsSilently() async {
        guard let database else { return }
        try? await database.saveSettings(settings)
    }

    /// 延迟按需请求通知权限（Section 11：启动时不弹窗，仅在真正需要发告警且为 `.app` 包时延迟申请）
    private func sendLazyNotification(title: String, body: String) async {
        guard Bundle.main.bundleURL.pathExtension.lowercased() == "app" else { return }
        let center = UNUserNotificationCenter.current()
        if !notificationAuthRequested {
            notificationAuthRequested = true
            _ = try? await center.requestAuthorization(options: [.alert, .sound])
        }
        let status = await center.notificationSettings().authorizationStatus
        guard status == .authorized || status == .provisional else { return }

        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: nil)
        try? await center.add(request)
    }

    private static func isOfflineClashError(_ error: Error) -> Bool {
        if let apiError = error as? ClashAPIError {
            switch apiError {
            case .networkError, .timeout:
                return true
            case .httpError, .invalidEndpoint, .nonLoopbackRejected, .decodingError:
                return false
            }
        }
        return false
    }
}
