import Foundation

/// 实时 VPN 与围栏链路状态快照（供 UI 500ms 同步与 Guardian 对账）
public struct LiveVPNStatus: Equatable, Sendable {
    public var coreReachable: Bool
    public var tunConfigEnabled: Bool
    public var tunInterfaceActive: Bool
    public var tunInterfaces: [TUNInterfaceInspector.TUNInterfaceInfo]
    public var isRuleMode: Bool
    public var rulesValid: Bool
    public var outboundSafety: OutboundSafetyStatus
    public var consecutiveCoreFailures: Int
    public var lineDownBlocked: Bool
    public var lineDownReason: String?
    public var externalCoreProcesses: [CoreProcessInfo]
    public var checkedAt: Date

    public init(
        coreReachable: Bool = false,
        tunConfigEnabled: Bool = false,
        tunInterfaceActive: Bool = false,
        tunInterfaces: [TUNInterfaceInspector.TUNInterfaceInfo] = [],
        isRuleMode: Bool = false,
        rulesValid: Bool = false,
        outboundSafety: OutboundSafetyStatus = .notConfigured,
        consecutiveCoreFailures: Int = 0,
        lineDownBlocked: Bool = false,
        lineDownReason: String? = nil,
        externalCoreProcesses: [CoreProcessInfo] = [],
        checkedAt: Date = Date()
    ) {
        self.coreReachable = coreReachable
        self.tunConfigEnabled = tunConfigEnabled
        self.tunInterfaceActive = tunInterfaceActive
        self.tunInterfaces = tunInterfaces
        self.isRuleMode = isRuleMode
        self.rulesValid = rulesValid
        self.outboundSafety = outboundSafety
        self.consecutiveCoreFailures = consecutiveCoreFailures
        self.lineDownBlocked = lineDownBlocked
        self.lineDownReason = lineDownReason
        self.externalCoreProcesses = externalCoreProcesses
        self.checkedAt = checkedAt
    }

    public var isVPNActive: Bool {
        coreReachable && tunConfigEnabled && tunInterfaceActive
    }

    public var isFullyHealthy: Bool {
        coreReachable && tunConfigEnabled && tunInterfaceActive && isRuleMode && rulesValid && outboundSafety.isValid
    }
}

/// 线路健康看门狗服务（actor，Swift 6 并发安全）
/// - R5：重启自动恢复武装（`effectiveArmed = armed || settings.hasConfiguredOutbound`）
/// - R6：500ms 同步、结合真实内核 `utun` 检测、6 秒重载冷却防误报、纯 WG 叶子测速超时不断线
/// - K5：非 WireGuard 叶子或策略组出站立即触发 `lineDownBlocked` 并关闭存量连接，恢复合规节点后自动解除
public actor WatchdogService {
    public typealias TUNInspector = @Sendable () -> [TUNInterfaceInspector.TUNInterfaceInfo]
    public typealias DNSConfigFallback = @Sendable (AccessMode) -> ClashDNSConfig?
    public typealias HealthUpdateHandler = @Sendable (HealthStatus, LiveVPNStatus) async -> Void
    public typealias BlockStateChangeHandler = @Sendable (_ lineDownBlocked: Bool, _ reason: String?) async -> Void
    public typealias AutoHealHandler = @Sendable (_ reasons: [String]) async -> Void
    public typealias AlertHandler = @Sendable (AlertType, String) async -> Void
    public typealias ProxiesUpdateHandler = @Sendable (_ proxies: [String: ClashProxyInfo]) async -> Void
    public typealias ClientSwitchDetectedHandler = @Sendable (_ newMode: AccessMode) async -> Void

    public static let defaultPollIntervalNanoseconds: UInt64 = 500_000_000 // 500ms
    public static let defaultDelayProbeInterval: TimeInterval = 15.0
    public static let defaultReloadCooldownSeconds: TimeInterval = 6.0
    public static let defaultAutoHealCooldownSeconds: TimeInterval = 15.0
    public static let defaultClientSwitchNotificationCooldownSeconds: TimeInterval = 3.0
    public static let defaultDelayTimeoutMs: Int = 5000
    public static let defaultDelayTestURLs: [String] = [
        "https://www.gstatic.com/generate_204",
        "http://cp.cloudflare.com/generate_204"
    ]

    public private(set) var armed: Bool = false
    public private(set) var settings: AppSettings
    public private(set) var health: HealthStatus = HealthStatus()
    public private(set) var consecutiveCoreFailures: Int = 0
    public private(set) var lineDownBlocked: Bool = false
    public private(set) var lineDownReason: String?
    public private(set) var lastProxies: [String: ClashProxyInfo] = [:]

    private var clashClient: (any ClashAPIControlling)?
    private let tunInspector: TUNInspector
    private let dnsConfigFallback: DNSConfigFallback?
    private let coreMonitor: CoreProcessMonitor

    private let pollIntervalNanoseconds: UInt64
    private let delayProbeInterval: TimeInterval
    private let reloadCooldownSeconds: TimeInterval
    private let autoHealCooldownSeconds: TimeInterval
    private let coreProcessScanInterval: TimeInterval
    private let clientSwitchNotificationCooldownSeconds: TimeInterval
    private let dnsFallbackCacheInterval: TimeInterval = 5.0
    private let delayTimeoutMs: Int
    private let delayTestURLs: [String]

    private var isReloadingConfig: Bool = false
    private var reloadEndedAt: Date?
    private var lastDelayProbeAt: Date?
    private var lastAutoHealAt: Date?
    private var lastCoreProcessScanAt: Date?
    private var lastSwitchNotificationAt: Date?
    private var lastSwitchNotifiedMode: AccessMode?
    private var lastDNSFallbackReadAt: Date?
    private var cachedDNSFallback: ClashDNSConfig?
    private var consecutiveProxiesFetchFailures: Int = 0
    private var expectedManagedRuleCount: Int = 0
    private var expectedBlockRuleCount: Int = 0
    private var lastExternalCoreProcesses: [CoreProcessInfo] = []
    private var lastTUNInterfaces: [TUNInterfaceInspector.TUNInterfaceInfo] = []
    private var previousLiveVPNActive: Bool = false

    private var pollingTask: Task<Void, Never>?

    // 状态边沿追踪，避免 500ms 轮询重复刷屏告警
    private var activeAlertFlags: Set<AlertType> = []

    private var onHealthUpdated: HealthUpdateHandler?
    private var onBlockStateChanged: BlockStateChangeHandler?
    private var onAutoHealNeeded: AutoHealHandler?
    private var onAlert: AlertHandler?
    private var onProxiesUpdated: ProxiesUpdateHandler?
    private var onRunningClientSwitchDetected: ClientSwitchDetectedHandler?

    /// R5：重开 `RouteGuard.app` 时若已配置专属出站，则自动处于武装监控态，不因内存 `armed` 复位而丢失看门狗
    public var effectiveArmed: Bool {
        armed || settings.hasConfiguredOutbound
    }

    public init(
        settings: AppSettings = AppSettings(),
        clashClient: (any ClashAPIControlling)? = nil,
        tunInspector: @escaping TUNInspector = { TUNInterfaceInspector.activeClashTUNInterfaces() },
        dnsConfigFallback: DNSConfigFallback? = nil,
        coreMonitor: CoreProcessMonitor = CoreProcessMonitor(),
        pollIntervalNanoseconds: UInt64 = WatchdogService.defaultPollIntervalNanoseconds,
        delayProbeInterval: TimeInterval = WatchdogService.defaultDelayProbeInterval,
        reloadCooldownSeconds: TimeInterval = WatchdogService.defaultReloadCooldownSeconds,
        autoHealCooldownSeconds: TimeInterval = WatchdogService.defaultAutoHealCooldownSeconds,
        coreProcessScanInterval: TimeInterval = 2.0,
        clientSwitchNotificationCooldownSeconds: TimeInterval = WatchdogService.defaultClientSwitchNotificationCooldownSeconds,
        delayTimeoutMs: Int = WatchdogService.defaultDelayTimeoutMs,
        delayTestURLs: [String] = WatchdogService.defaultDelayTestURLs,
        onHealthUpdated: HealthUpdateHandler? = nil,
        onBlockStateChanged: BlockStateChangeHandler? = nil,
        onAutoHealNeeded: AutoHealHandler? = nil,
        onAlert: AlertHandler? = nil,
        onProxiesUpdated: ProxiesUpdateHandler? = nil,
        onRunningClientSwitchDetected: ClientSwitchDetectedHandler? = nil
    ) {
        self.settings = settings
        self.clashClient = clashClient
        self.tunInspector = tunInspector
        self.dnsConfigFallback = dnsConfigFallback
        self.coreMonitor = coreMonitor
        self.pollIntervalNanoseconds = pollIntervalNanoseconds
        self.delayProbeInterval = delayProbeInterval
        self.reloadCooldownSeconds = reloadCooldownSeconds
        self.autoHealCooldownSeconds = autoHealCooldownSeconds
        self.coreProcessScanInterval = coreProcessScanInterval
        self.clientSwitchNotificationCooldownSeconds = clientSwitchNotificationCooldownSeconds
        self.delayTimeoutMs = delayTimeoutMs
        self.delayTestURLs = delayTestURLs.isEmpty ? Self.defaultDelayTestURLs : delayTestURLs
        self.onHealthUpdated = onHealthUpdated
        self.onBlockStateChanged = onBlockStateChanged
        self.onAutoHealNeeded = onAutoHealNeeded
        self.onAlert = onAlert
        self.onProxiesUpdated = onProxiesUpdated
        self.onRunningClientSwitchDetected = onRunningClientSwitchDetected
    }

    // MARK: - Lifecycle & Configuration

    public func arm() {
        armed = true
    }

    public func disarm() {
        armed = false
    }

    public func updateSettings(_ newSettings: AppSettings) async {
        let previousMasterEnabled = self.settings.masterEnabled
        let modeChanged = self.settings.accessMode != newSettings.accessMode
        let outboundChanged = self.settings.wgOutboundName != newSettings.wgOutboundName
            || self.settings.hasConfiguredOutbound != newSettings.hasConfiguredOutbound

        if modeChanged {
            lastDNSFallbackReadAt = nil
            cachedDNSFallback = nil
            lastSwitchNotificationAt = nil
            lastSwitchNotifiedMode = nil
        }
        if modeChanged || outboundChanged {
            consecutiveProxiesFetchFailures = 0
        }

        self.settings = newSettings

        if !newSettings.masterEnabled {
            let wasBlocked = lineDownBlocked
            lineDownBlocked = false
            lineDownReason = nil
            if previousMasterEnabled {
                activeAlertFlags.remove(.ruleMissing)
                activeAlertFlags.remove(.outboundFallback)
                activeAlertFlags.remove(.tunOff)
            }
            if wasBlocked {
                await onBlockStateChanged?(false, "围栏总开关已关闭")
            }
        } else if !previousMasterEnabled && newSettings.masterEnabled {
            lastAutoHealAt = nil
        }
    }

    public func updateClient(_ newClient: (any ClashAPIControlling)?) {
        self.clashClient = newClient
        self.lastProxies = [:]
        self.lastSwitchNotificationAt = nil
        self.lastSwitchNotifiedMode = nil
        self.consecutiveProxiesFetchFailures = 0
    }

    public func updateExpectedRuleCounts(managed: Int, block: Int) {
        let newManaged = max(0, managed)
        let newBlock = max(0, block)
        if (expectedManagedRuleCount == 0 && newManaged > 0)
            || (expectedBlockRuleCount == 0 && newBlock > 0) {
            lastAutoHealAt = nil
        }
        expectedManagedRuleCount = newManaged
        expectedBlockRuleCount = newBlock
    }

    public func setHandlers(
        onHealthUpdated: HealthUpdateHandler? = nil,
        onBlockStateChanged: BlockStateChangeHandler? = nil,
        onAutoHealNeeded: AutoHealHandler? = nil,
        onAlert: AlertHandler? = nil,
        onProxiesUpdated: ProxiesUpdateHandler? = nil,
        onRunningClientSwitchDetected: ClientSwitchDetectedHandler? = nil
    ) {
        if let onHealthUpdated { self.onHealthUpdated = onHealthUpdated }
        if let onBlockStateChanged { self.onBlockStateChanged = onBlockStateChanged }
        if let onAutoHealNeeded { self.onAutoHealNeeded = onAutoHealNeeded }
        if let onAlert { self.onAlert = onAlert }
        if let onProxiesUpdated { self.onProxiesUpdated = onProxiesUpdated }
        if let onRunningClientSwitchDetected { self.onRunningClientSwitchDetected = onRunningClientSwitchDetected }
    }

    /// 检测用户是否已切换至另一个受支持的 Clash 客户端（FlClash ↔ Clash Verge Rev）
    /// - 仅在 `currentMode` 为 `.flClashController` 或 `.vergeController` 且有且仅有另一个受支持客户端正在运行时才建议切换
    /// - 默认（`currentClientInactive == false`）时若当前客户端内核仍在运行则保留用户意图返回 `nil`
    /// - 当 `currentClientInactive == true`（当前客户端 TUN 关闭或控制口不可达）时，即使旧客户端仍在后台存活也切换到唯一的另一运行客户端
    public static func detectActiveClientSwitch(
        currentMode: AccessMode,
        coreProcesses: [CoreProcessInfo],
        currentClientInactive: Bool = false
    ) -> AccessMode? {
        guard currentMode == .flClashController || currentMode == .vergeController else {
            return nil
        }

        var runningModes = Set<AccessMode>()
        for process in coreProcesses {
            switch process.clientKind {
            case .flClash:
                runningModes.insert(.flClashController)
            case .clashVerge:
                runningModes.insert(.vergeController)
            case .mihomo, .routeGuardEmbedded:
                break
            }
        }

        if !currentClientInactive && runningModes.contains(currentMode) {
            return nil
        }

        let otherModes = runningModes.filter { $0 != currentMode }
        guard otherModes.count == 1, let targetMode = otherModes.first else {
            return nil
        }
        return targetMode
    }

    public func start() {
        guard pollingTask == nil else { return }
        let interval = pollIntervalNanoseconds
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { break }
                _ = await self.pollOnce()
                try? await Task.sleep(nanoseconds: interval)
            }
        }
    }

    public func stop() {
        pollingTask?.cancel()
        pollingTask = nil
    }

    // MARK: - Reload Window Suppression (R6: 6s cooldown)

    public func beginConfigReload(now: Date = Date()) {
        isReloadingConfig = true
        reloadEndedAt = nil
        _ = now
    }

    public func endConfigReload(now: Date = Date()) {
        isReloadingConfig = false
        reloadEndedAt = now
        lastDNSFallbackReadAt = nil
    }

    public func isInReloadSuppressionWindow(now: Date = Date()) -> Bool {
        if isReloadingConfig {
            return true
        }
        guard let endedAt = reloadEndedAt else {
            return false
        }
        let elapsed = now.timeIntervalSince(endedAt)
        return elapsed < reloadCooldownSeconds
    }

    // MARK: - Live Status Snapshot

    public func liveVPNStatus() -> LiveVPNStatus {
        LiveVPNStatus(
            coreReachable: health.coreReachable,
            tunConfigEnabled: health.tunConfigEnabled,
            tunInterfaceActive: health.tunInterfaceActive,
            tunInterfaces: lastTUNInterfaces,
            isRuleMode: health.isRuleMode,
            rulesValid: health.rulesValid,
            outboundSafety: health.outboundSafety,
            consecutiveCoreFailures: consecutiveCoreFailures,
            lineDownBlocked: lineDownBlocked,
            lineDownReason: lineDownReason,
            externalCoreProcesses: lastExternalCoreProcesses,
            checkedAt: health.checkedAt
        )
    }

    // MARK: - Single Poll Execution

    @discardableResult
    public func pollOnce(now: Date = Date(), forceDelayProbe: Bool = false) async -> HealthStatus {
        // 1. 始终从内核真实探测 utun 接口，绝不轻信 Clash /configs 的 tun.enable
        let activeTUNs = tunInspector()
        lastTUNInterfaces = activeTUNs
        let tunActive = !activeTUNs.isEmpty
        let tunAddresses = activeTUNs.flatMap(\.addresses)

        // 2. 周期刷新外部 Clash 内核进程快照
        if lastCoreProcessScanAt == nil || now.timeIntervalSince(lastCoreProcessScanAt!) >= coreProcessScanInterval {
            lastExternalCoreProcesses = coreMonitor.detectCoreProcesses(includeEmbedded: false)
            lastCoreProcessScanAt = now
        }

        // 未武装且未配置专属出站时，仅更新被动 TUN 状态，不触发阻断或告警
        guard effectiveArmed else {
            if !settings.masterEnabled && lineDownBlocked {
                lineDownBlocked = false
                lineDownReason = nil
                await onBlockStateChanged?(false, "围栏总开关已关闭")
            }
            health.tunInterfaceActive = tunActive
            health.tunAddresses = tunAddresses
            health.checkedAt = now
            previousLiveVPNActive = health.isVPNActive
            let snapshot = liveVPNStatus()
            await onHealthUpdated?(health, snapshot)
            await notifyRunningClientSwitchIfNeeded(now: now)
            return health
        }

        let inReloadSuppression = isInReloadSuppressionWindow(now: now)

        // 3. 探测 Clash 控制口 /configs
        guard let client = clashClient else {
            return await handleCoreUnreachable(
                tunActive: tunActive,
                tunAddresses: tunAddresses,
                inReloadSuppression: inReloadSuppression,
                now: now
            )
        }

        let config: ClashConfig
        do {
            config = try await client.getConfig()
        } catch {
            return await handleCoreUnreachable(
                tunActive: tunActive,
                tunAddresses: tunAddresses,
                inReloadSuppression: inReloadSuppression,
                now: now
            )
        }

        // 控制口恢复可达
        consecutiveCoreFailures = 0
        activeAlertFlags.remove(.coreDown)

        let mode = config.mode ?? ""
        let tunConfigEnabled = config.tun?.enable ?? false
        let liveVPNActive = tunActive && tunConfigEnabled
        if !previousLiveVPNActive && liveVPNActive {
            lastAutoHealAt = nil
            consecutiveCoreFailures = 0
            consecutiveProxiesFetchFailures = 0
        }
        let ipv6Enabled = config.ipv6 ?? false
        let resolvedDNS = config.dns ?? readCachedDNSFallback(now: now)
        let dnsRespectRules = resolvedDNS?.respectRules ?? false
        let dnsIPv6Enabled = resolvedDNS?.ipv6 ?? false
        let findProcessMode = config.findProcessMode ?? ""

        // 4. 拉取 /rules、/providers/rules、/proxies 并校验规则与出站安全
        var rulesValid = true
        var ruleIssues: [String] = []
        var outboundSafety: OutboundSafetyStatus = settings.hasConfiguredOutbound ? .missing(name: settings.wgOutboundName) : .notConfigured

        do {
            let rulesResp = try await client.getRules()
            let orderResult = ClashRuleValidator.validateRuleOrder(
                rules: rulesResp.rules,
                blockProviderName: settings.blockRuleProviderName,
                managedProviderName: settings.ruleProviderName,
                wgOutboundName: settings.wgOutboundName,
                allowLAN: settings.allowLAN
            )
            if !orderResult.isValid {
                rulesValid = false
                ruleIssues.append(contentsOf: orderResult.issues)
            }
        } catch {
            rulesValid = false
            ruleIssues.append("读取 Clash 规则列表失败：\(error.localizedDescription)")
        }

        do {
            let providersResp = try await client.getRuleProviders()
            let blockProvider = providersResp.providers[settings.blockRuleProviderName]
            if blockProvider == nil {
                rulesValid = false
                ruleIssues.append("缺少阻断规则集 provider：\(settings.blockRuleProviderName)")
            }
            let managedProvider = providersResp.providers[settings.ruleProviderName]
            if managedProvider == nil {
                rulesValid = false
                ruleIssues.append("缺少围栏规则集 provider：\(settings.ruleProviderName)")
            }
            if settings.masterEnabled {
                if expectedManagedRuleCount > 0,
                   let managedProvider,
                   let actualCount = managedProvider.ruleCount,
                   actualCount < expectedManagedRuleCount {
                    rulesValid = false
                    ruleIssues.append("围栏规则集 \(settings.ruleProviderName) 规则数不足（当前 \(actualCount)，预期至少 \(expectedManagedRuleCount)）")
                }
                if (settings.blockAllManaged || lineDownBlocked),
                   expectedBlockRuleCount > 0,
                   let blockProvider,
                   let actualBlockCount = blockProvider.ruleCount,
                   actualBlockCount < expectedBlockRuleCount {
                    rulesValid = false
                    ruleIssues.append("阻断规则集 \(settings.blockRuleProviderName) 规则数不足（当前 \(actualBlockCount)，预期至少 \(expectedBlockRuleCount)）")
                }
            }
        } catch {
            rulesValid = false
            ruleIssues.append("读取 Clash 规则集 provider 失败：\(error.localizedDescription)")
        }

        var updatedProxiesSnapshot: [String: ClashProxyInfo]?
        do {
            let proxiesResp = try await client.getProxies()
            consecutiveProxiesFetchFailures = 0
            outboundSafety = ClashRuleValidator.validateOutboundSafety(
                outboundName: settings.wgOutboundName,
                proxies: proxiesResp.proxies
            )
            if proxiesResp.proxies != lastProxies {
                lastProxies = proxiesResp.proxies
                updatedProxiesSnapshot = proxiesResp.proxies
            }
        } catch {
            consecutiveProxiesFetchFailures += 1
            if !settings.hasConfiguredOutbound {
                outboundSafety = .notConfigured
            } else if (inReloadSuppression || consecutiveProxiesFetchFailures < ProtectionEvaluator.coreDownFailureThreshold)
                        && health.outboundSafety.isValid {
                // 重载窗口或单次瞬时 /proxies 拉取失败时保留上次合规状态，避免误触发 lineDownBlocked 与大量 off_route 告警
                outboundSafety = health.outboundSafety
            } else {
                outboundSafety = .missing(name: settings.wgOutboundName)
            }
        }

        // 5. K5 出站合规与自动断网/恢复状态机
        await updateLineDownBlockState(
            outboundSafety: outboundSafety,
            client: client,
            inReloadSuppression: inReloadSuppression
        )

        // 6. 延迟探测（对任意合规的独立代理叶子出站，且在重载窗口及结束后 6s 内完全抑制）
        var outboundDelayMs = health.outboundDelayMs
        var outboundDelayError = health.outboundDelayError

        if outboundSafety.isValid && settings.hasConfiguredOutbound {
            if !inReloadSuppression {
                let shouldProbe = forceDelayProbe
                    || lastDelayProbeAt == nil
                    || now.timeIntervalSince(lastDelayProbeAt!) >= delayProbeInterval
                if shouldProbe {
                    lastDelayProbeAt = now
                    let probeResult = await probeOutboundDelay(
                        outboundName: settings.wgOutboundName,
                        client: client
                    )
                    outboundDelayMs = probeResult.delayMs
                    outboundDelayError = probeResult.error
                    // 严格遵循 R6 / K5：独立代理叶子节点测速超时仅记录告警，绝不设置 lineDownBlocked
                }
            }
        } else {
            outboundDelayMs = nil
            outboundDelayError = nil
        }

        // 7. 组装全新值类型 HealthStatus 快照
        let newHealth = HealthStatus(
            coreReachable: true,
            tunConfigEnabled: tunConfigEnabled,
            tunInterfaceActive: tunActive,
            tunAddresses: tunAddresses,
            mode: mode,
            rulesValid: rulesValid,
            ruleValidationIssues: ruleIssues,
            ipv6Enabled: ipv6Enabled,
            dnsRespectRules: dnsRespectRules,
            dnsIPv6Enabled: dnsIPv6Enabled,
            findProcessMode: findProcessMode,
            outboundSafety: outboundSafety,
            outboundDelayMs: outboundDelayMs,
            outboundDelayError: outboundDelayError,
            checkedAt: now
        )
        self.health = newHealth
        previousLiveVPNActive = newHealth.isVPNActive

        // 8. 边沿触发告警
        await emitTransitionAlerts(for: newHealth, inReloadSuppression: inReloadSuppression)

        // 9. 自愈触发：VPN 已开但规则未生效或非 Rule 模式（限频防抖）
        let effectiveTUNActive = tunActive && tunConfigEnabled
        if settings.masterEnabled
            && newHealth.coreReachable
            && effectiveTUNActive
            && (!newHealth.rulesValid || !newHealth.isRuleMode)
            && !inReloadSuppression {
            let canTriggerHeal = lastAutoHealAt == nil
                || now.timeIntervalSince(lastAutoHealAt!) >= autoHealCooldownSeconds
            if canTriggerHeal {
                lastAutoHealAt = now
                var healReasons: [String] = []
                if !newHealth.isRuleMode {
                    healReasons.append("Clash 当前模式为 \(newHealth.mode.isEmpty ? "未知" : newHealth.mode)（非 Rule 模式）")
                }
                if !newHealth.rulesValid {
                    healReasons.append(contentsOf: newHealth.ruleValidationIssues)
                }
                await onAutoHealNeeded?(healReasons)
            }
        }

        let snapshot = liveVPNStatus()
        await onHealthUpdated?(newHealth, snapshot)
        if let updatedProxiesSnapshot {
            await onProxiesUpdated?(updatedProxiesSnapshot)
        }
        await notifyRunningClientSwitchIfNeeded(now: now)
        return newHealth
    }

    // MARK: - Internal Helpers

    private func handleCoreUnreachable(
        tunActive: Bool,
        tunAddresses: [String],
        inReloadSuppression: Bool,
        now: Date
    ) async -> HealthStatus {
        if lastCoreProcessScanAt != now {
            lastExternalCoreProcesses = coreMonitor.detectCoreProcesses(includeEmbedded: false)
            lastCoreProcessScanAt = now
        }

        if !inReloadSuppression {
            consecutiveCoreFailures += 1
        }

        if consecutiveCoreFailures >= ProtectionEvaluator.coreDownFailureThreshold {
            let downHealth = HealthStatus(
                coreReachable: false,
                tunConfigEnabled: false,
                tunInterfaceActive: tunActive,
                tunAddresses: tunAddresses,
                mode: "",
                rulesValid: false,
                ruleValidationIssues: ["Clash 内核不可达"],
                ipv6Enabled: false,
                dnsRespectRules: false,
                dnsIPv6Enabled: false,
                findProcessMode: "",
                outboundSafety: settings.hasConfiguredOutbound ? .missing(name: settings.wgOutboundName) : .notConfigured,
                outboundDelayMs: nil,
                outboundDelayError: nil,
                checkedAt: now
            )
            self.health = downHealth
            await emitAlertOnce(.coreDown, detail: "Clash 控制口连续 \(consecutiveCoreFailures) 次探测失败")
        } else {
            // 尚未达到连续 2 次失败阈值（或处于重载抑制窗口）：保留先前的模式/规则状态，仅同步实时内核 utun 状态
            health.coreReachable = false
            health.tunInterfaceActive = tunActive
            health.tunAddresses = tunAddresses
            health.checkedAt = now
        }

        if !settings.masterEnabled && lineDownBlocked {
            lineDownBlocked = false
            lineDownReason = nil
            await onBlockStateChanged?(false, "围栏总开关已关闭")
        }

        previousLiveVPNActive = health.isVPNActive
        let snapshot = liveVPNStatus()
        await onHealthUpdated?(health, snapshot)
        await notifyRunningClientSwitchIfNeeded(now: now)
        return health
    }

    private func notifyRunningClientSwitchIfNeeded(now: Date) async {
        guard let onRunningClientSwitchDetected else { return }
        let currentClientInactive = effectiveArmed
            ? (!health.coreReachable || !health.tunConfigEnabled)
            : !health.tunInterfaceActive
        guard let detectedMode = Self.detectActiveClientSwitch(
            currentMode: settings.accessMode,
            coreProcesses: lastExternalCoreProcesses,
            currentClientInactive: currentClientInactive
        ) else {
            return
        }

        if let lastNotifiedMode = lastSwitchNotifiedMode,
           lastNotifiedMode == detectedMode,
           let lastAt = lastSwitchNotificationAt,
           now.timeIntervalSince(lastAt) < clientSwitchNotificationCooldownSeconds {
            return
        }

        lastSwitchNotifiedMode = detectedMode
        lastSwitchNotificationAt = now
        await onRunningClientSwitchDetected(detectedMode)
    }

    private func readCachedDNSFallback(now: Date) -> ClashDNSConfig? {
        guard let dnsConfigFallback else { return nil }
        if let lastRead = lastDNSFallbackReadAt,
           now.timeIntervalSince(lastRead) < dnsFallbackCacheInterval {
            return cachedDNSFallback
        }
        let fresh = dnsConfigFallback(settings.accessMode)
        cachedDNSFallback = fresh
        lastDNSFallbackReadAt = now
        return fresh
    }

    private func updateLineDownBlockState(
        outboundSafety: OutboundSafetyStatus,
        client: any ClashAPIControlling,
        inReloadSuppression: Bool
    ) async {
        guard settings.masterEnabled, !settings.blockAllManaged, settings.hasConfiguredOutbound else {
            if lineDownBlocked {
                lineDownBlocked = false
                lineDownReason = nil
                await onBlockStateChanged?(false, nil)
            }
            activeAlertFlags.remove(.outboundFallback)
            return
        }

        let shouldBlock = ProtectionEvaluator.shouldTriggerLineDownBlock(outboundSafety: outboundSafety)
        if shouldBlock {
            let isExplicitlyUnsafeOutbound: Bool
            switch outboundSafety {
            case .strategyGroup, .builtInNonProxy:
                isExplicitlyUnsafeOutbound = true
            case .validProxyLeaf, .notConfigured, .missing:
                isExplicitlyUnsafeOutbound = false
            }

            // 重载抑制窗口内仅豁免瞬时缺失（.missing），策略组或内建直连/阻断节点必须立即触发阻断
            if inReloadSuppression && !lineDownBlocked && !isExplicitlyUnsafeOutbound {
                return
            }
            let reason = outboundSafety.summary
            let transitioned = !lineDownBlocked || lineDownReason != reason
            lineDownBlocked = true
            lineDownReason = reason

            if transitioned {
                await emitAlertOnce(.outboundFallback, detail: reason)
                try? await client.closeAllConnections()
                await onBlockStateChanged?(true, reason)
            }
        } else {
            activeAlertFlags.remove(.outboundFallback)
            if lineDownBlocked {
                lineDownBlocked = false
                lineDownReason = nil
                await onBlockStateChanged?(false, nil)
            }
        }
    }

    private func probeOutboundDelay(
        outboundName: String,
        client: any ClashAPIControlling
    ) async -> (delayMs: Int?, error: String?) {
        var lastErrorDescription: String?
        for testURL in delayTestURLs {
            do {
                let delay = try await client.measureProxyDelay(
                    name: outboundName,
                    testURL: testURL,
                    timeoutMs: delayTimeoutMs
                )
                return (delay, nil)
            } catch {
                lastErrorDescription = error.localizedDescription
            }
        }
        return (nil, lastErrorDescription ?? "测速超时")
    }

    private func emitTransitionAlerts(for status: HealthStatus, inReloadSuppression: Bool) async {
        let effectiveTUNActive = status.tunInterfaceActive && status.tunConfigEnabled
        if settings.masterEnabled {
            if !effectiveTUNActive {
                let detail = !status.tunConfigEnabled
                    ? "当前 Clash 客户端未开启 TUN 模式（tun.enable=false）"
                    : "未检测到活跃的 VPN TUN 网卡（tun.enable=true）"
                await emitAlertOnce(.tunOff, detail: detail)
            } else {
                activeAlertFlags.remove(.tunOff)
            }

            if effectiveTUNActive && (!status.rulesValid || !status.isRuleMode) {
                if !inReloadSuppression {
                    let detail = status.ruleValidationIssues.isEmpty
                        ? "Clash 当前模式为 \(status.mode)"
                        : status.ruleValidationIssues.joined(separator: "；")
                    await emitAlertOnce(.ruleMissing, detail: detail)
                }
            } else {
                activeAlertFlags.remove(.ruleMissing)
            }
        } else {
            activeAlertFlags.remove(.tunOff)
            activeAlertFlags.remove(.ruleMissing)
        }

        if status.ipv6Enabled || status.dnsIPv6Enabled {
            await emitAlertOnce(.ipv6Enabled, detail: "Clash 或 DNS 仍启用 IPv6，存在泄漏风险")
        } else {
            activeAlertFlags.remove(.ipv6Enabled)
        }

        if !status.dnsRespectRules {
            await emitAlertOnce(.dnsLeakRisk, detail: "Clash DNS 未启用 respect-rules")
        } else {
            activeAlertFlags.remove(.dnsLeakRisk)
        }
    }

    private func emitAlertOnce(_ type: AlertType, detail: String) async {
        guard !activeAlertFlags.contains(type) else { return }
        activeAlertFlags.insert(type)
        await onAlert?(type, detail)
    }
}
