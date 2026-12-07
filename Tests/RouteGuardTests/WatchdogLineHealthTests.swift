import Foundation
import Darwin
import Testing
@testable import RouteGuardCore

// MARK: - Deterministic Mock Clash API

private actor MockWatchdogClashClient: ClashAPIControlling {
    var configError: Error?
    var proxiesError: Error?
    var config = ClashConfig(
        mode: "rule",
        ipv6: false,
        findProcessMode: "always",
        allowLan: false,
        tun: ClashTUNConfig(enable: true, stack: "gvisor", autoRoute: true),
        dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
    )
    var rules: [ClashRule] = [
        ClashRule(type: "IP-CIDR", payload: "198.51.100.10/32", proxy: "DIRECT"),
        ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
        ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG"),
        ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
    ]
    var providers: [String: ClashRuleProvider] = [
        "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
        "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 2)
    ]
    var proxies: [String: ClashProxyInfo] = [
        "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
        "Auto": ClashProxyInfo(name: "Auto", type: "URLTest", all: ["US-Oregon-WG"]),
        "SelectorGroup": ClashProxyInfo(name: "SelectorGroup", type: "Selector", all: ["US-Oregon-WG", "DIRECT"]),
        "FallbackGroup": ClashProxyInfo(name: "FallbackGroup", type: "Fallback", all: ["US-Oregon-WG", "DIRECT"]),
        "SS-Node": ClashProxyInfo(name: "SS-Node", type: "Shadowsocks"),
        "US-Reality": ClashProxyInfo(name: "US-Reality", type: "Vless"),
        "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct"),
        "REJECT": ClashProxyInfo(name: "REJECT", type: "Reject")
    ]

    var delayResultsByURL: [String: Result<Int, Error>] = [
        "https://www.gstatic.com/generate_204": .success(45),
        "http://cp.cloudflare.com/generate_204": .success(60)
    ]
    var delayCallCount: Int = 0
    var delayCalledURLs: [String] = []
    var closeAllConnectionsCount: Int = 0

    func setConfigError(_ error: Error?) {
        self.configError = error
    }

    func setProxiesError(_ error: Error?) {
        self.proxiesError = error
    }

    func setConfig(_ config: ClashConfig) {
        self.config = config
    }

    func setRules(_ rules: [ClashRule]) {
        self.rules = rules
    }

    func setProviders(_ providers: [String: ClashRuleProvider]) {
        self.providers = providers
    }

    func setProxies(_ proxies: [String: ClashProxyInfo]) {
        self.proxies = proxies
    }

    func setDelayResults(_ results: [String: Result<Int, Error>]) {
        self.delayResultsByURL = results
    }

    func getConfig() async throws -> ClashConfig {
        if let configError { throw configError }
        return config
    }

    func reloadConfig(path: String, force: Bool) async throws {}
    func patchConfig(_ body: [String: AnyCodableValue]) async throws {}

    func getRules() async throws -> ClashRulesResponse {
        ClashRulesResponse(rules: rules)
    }

    func getRuleProviders() async throws -> ClashRuleProvidersResponse {
        ClashRuleProvidersResponse(providers: providers)
    }

    func updateRuleProvider(name: String) async throws {}

    func getProxies() async throws -> ClashProxiesResponse {
        if let proxiesError { throw proxiesError }
        return ClashProxiesResponse(proxies: proxies)
    }

    func measureProxyDelay(name: String, testURL: String, timeoutMs: Int) async throws -> Int {
        delayCallCount += 1
        delayCalledURLs.append(testURL)
        if let result = delayResultsByURL[testURL] {
            return try result.get()
        }
        throw ClashAPIError.timeout
    }

    func getConnections() async throws -> ClashConnectionsSnapshot {
        ClashConnectionsSnapshot(connections: [])
    }

    func closeConnection(id: String) async throws {}

    func closeAllConnections() async throws {
        closeAllConnectionsCount += 1
    }
}

private actor EventRecorder {
    var blockEvents: [(Bool, String?)] = []
    var autoHealEvents: [[String]] = []
    var alerts: [(AlertType, String)] = []
    var proxySnapshots: [[String: ClashProxyInfo]] = []
    var detectedClientSwitches: [AccessMode] = []

    func recordBlock(_ blocked: Bool, _ reason: String?) {
        blockEvents.append((blocked, reason))
    }

    func recordAutoHeal(_ reasons: [String]) {
        autoHealEvents.append(reasons)
    }

    func recordAlert(_ type: AlertType, _ detail: String) {
        alerts.append((type, detail))
    }

    func recordProxies(_ proxies: [String: ClashProxyInfo]) {
        proxySnapshots.append(proxies)
    }

    func recordClientSwitch(_ mode: AccessMode) {
        detectedClientSwitches.append(mode)
    }
}

private actor MockGuardianIPC: GuardianIPCControlling {
    var shutdownCalled = false
    var syncCount = 0

    func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus {
        syncCount += 1
        return GuardianStatus(state: .yieldedToVPN)
    }

    func fetchStatus() async throws -> GuardianStatus {
        GuardianStatus(state: .yieldedToVPN)
    }

    func flushDNS() async throws -> GuardianStatus? {
        GuardianStatus(state: .yieldedToVPN)
    }

    func shutdown() async throws {
        shutdownCalled = true
    }
}

private actor FailingShutdownGuardianIPC: GuardianIPCControlling {
    func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus {
        GuardianStatus(state: .yieldedToVPN)
    }

    func fetchStatus() async throws -> GuardianStatus {
        GuardianStatus(state: .yieldedToVPN)
    }

    func flushDNS() async throws -> GuardianStatus? {
        GuardianStatus(state: .yieldedToVPN)
    }

    func shutdown() async throws {
        throw GuardianIPCError.connectFailed(ENOENT, "socket missing")
    }
}

private actor HangingShutdownGuardianIPC: GuardianIPCControlling {
    let sleepNanoseconds: UInt64

    init(sleepNanoseconds: UInt64 = 5_000_000_000) {
        self.sleepNanoseconds = sleepNanoseconds
    }

    func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus {
        GuardianStatus(state: .yieldedToVPN)
    }

    func fetchStatus() async throws -> GuardianStatus {
        GuardianStatus(state: .yieldedToVPN)
    }

    func flushDNS() async throws -> GuardianStatus? {
        GuardianStatus(state: .yieldedToVPN)
    }

    func shutdown() async throws {
        try? await Task.sleep(nanoseconds: sleepNanoseconds)
    }
}

// MARK: - Test Suite

@Suite("Watchdog, CoreProcessMonitor, ProcessController & Guardian IPC/Installer Tests")
struct WatchdogLineHealthTests {
    private func makeSettings(outbound: String = "US-Oregon-WG") -> AppSettings {
        AppSettings(
            wgOutboundName: outbound,
            onCoreDown: .blockNetwork,
            allowLAN: false,
            masterEnabled: true,
            blockAllManaged: false
        )
    }

    @Test("R5: effectiveArmed auto-resumes when hasConfiguredOutbound is true even if armed is false")
    func effectiveArmedAutoResumesOnRelaunch() async {
        let configuredWatchdog = WatchdogService(settings: makeSettings(outbound: "US-Oregon-WG"))
        #expect(await configuredWatchdog.armed == false)
        #expect(await configuredWatchdog.effectiveArmed == true)

        let unconfiguredWatchdog = WatchdogService(settings: makeSettings(outbound: ""))
        #expect(await unconfiguredWatchdog.armed == false)
        #expect(await unconfiguredWatchdog.effectiveArmed == false)
        await unconfiguredWatchdog.arm()
        #expect(await unconfiguredWatchdog.effectiveArmed == true)
    }

    @Test("R6: Real kernel utun detection overrides stale tun.enable=true in Clash config")
    func realUtunOverridesStaleTunEnable() async {
        let mockClient = MockWatchdogClashClient()
        let watchdog = WatchdogService(
            settings: makeSettings(),
            clashClient: mockClient,
            tunInspector: { [] }, // No active kernel utun!
            coreMonitor: CoreProcessMonitor { _, _ in "" }
        )

        let health = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 1000))
        #expect(health.coreReachable == true)
        #expect(health.tunConfigEnabled == true)
        #expect(health.tunInterfaceActive == false)
        #expect(health.isVPNActive == false)

        let live = await watchdog.liveVPNStatus()
        #expect(live.tunConfigEnabled == true)
        #expect(live.tunInterfaceActive == false)
        #expect(live.isVPNActive == false)
    }

    @Test("R6: 6-second reload cooldown suppresses delay probes and prevents HTTP 504 false alarms")
    func reloadCooldownSuppressesDelayProbes() async {
        let mockClient = MockWatchdogClashClient()
        await mockClient.setDelayResults([
            "https://www.gstatic.com/generate_204": .failure(ClashAPIError.httpError(statusCode: 504, body: "reloading")),
            "http://cp.cloudflare.com/generate_204": .failure(ClashAPIError.httpError(statusCode: 504, body: "reloading"))
        ])

        let watchdog = WatchdogService(
            settings: makeSettings(),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            delayProbeInterval: 1.0,
            reloadCooldownSeconds: 6.0
        )

        let t0 = Date(timeIntervalSince1970: 2000)
        await watchdog.beginConfigReload(now: t0)

        // During reload: delay probe MUST be suppressed
        let duringReload = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5), forceDelayProbe: true)
        #expect(await mockClient.delayCallCount == 0)
        #expect(duringReload.outboundDelayError == nil)

        // End reload at t0 + 1.0s
        let reloadEnd = t0.addingTimeInterval(1.0)
        await watchdog.endConfigReload(now: reloadEnd)

        // At +5.9s after reloadEnd: STILL suppressed
        let at59 = await watchdog.pollOnce(now: reloadEnd.addingTimeInterval(5.9), forceDelayProbe: true)
        #expect(await mockClient.delayCallCount == 0)
        #expect(at59.outboundDelayError == nil)

        // At +6.0s after reloadEnd: cooldown expired -> probe executes!
        await mockClient.setDelayResults([
            "https://www.gstatic.com/generate_204": .success(38)
        ])
        let at60 = await watchdog.pollOnce(now: reloadEnd.addingTimeInterval(6.0), forceDelayProbe: true)
        #expect(await mockClient.delayCallCount == 1)
        #expect(at60.outboundDelayMs == 38)
        #expect(at60.outboundDelayError == nil)
    }

    @Test("R6/K5: Dual delay URL fallback works, and pure WireGuard leaf timeout records warning WITHOUT lineDownBlocked")
    func pureWireGuardLeafTimeoutDoesNotBlockLine() async {
        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()

        let watchdog = WatchdogService(
            settings: makeSettings(),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            delayProbeInterval: 1.0,
            onBlockStateChanged: { blocked, reason in await recorder.recordBlock(blocked, reason) }
        )

        // Primary fails, secondary Cloudflare succeeds
        await mockClient.setDelayResults([
            "https://www.gstatic.com/generate_204": .failure(ClashAPIError.timeout),
            "http://cp.cloudflare.com/generate_204": .success(77)
        ])
        let fallbackHealth = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 3000), forceDelayProbe: true)
        #expect(fallbackHealth.outboundDelayMs == 77)
        #expect(fallbackHealth.outboundDelayError == nil)
        #expect(await watchdog.lineDownBlocked == false)

        // Both URLs timeout on a valid WireGuard leaf -> warning ONLY, NEVER lineDownBlocked!
        await mockClient.setDelayResults([
            "https://www.gstatic.com/generate_204": .failure(ClashAPIError.timeout),
            "http://cp.cloudflare.com/generate_204": .failure(ClashAPIError.timeout)
        ])
        let timeoutHealth = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 3020), forceDelayProbe: true)
        #expect(timeoutHealth.outboundSafety == .validProxyLeaf)
        #expect(timeoutHealth.outboundDelayMs == nil)
        #expect(timeoutHealth.outboundDelayError != nil)
        #expect(await watchdog.lineDownBlocked == false)
        #expect(await mockClient.closeAllConnectionsCount == 0)
        #expect(await recorder.blockEvents.isEmpty)
    }

    @Test("K5: Strategy group or non-WireGuard outbound triggers lineDownBlocked + closes connections, and auto-recovers on WG leaf")
    func unsafeOutboundBlocksAndAutoRecovers() async {
        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()

        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onBlockStateChanged: { blocked, reason in await recorder.recordBlock(blocked, reason) },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) }
        )

        // Start healthy
        let initial = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 4000))
        #expect(initial.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)

        let unsafeOutbounds: [(String, ClashProxyInfo)] = [
            ("SelectorGroup", ClashProxyInfo(name: "SelectorGroup", type: "Selector", all: ["US-Oregon-WG", "DIRECT"])),
            ("FallbackGroup", ClashProxyInfo(name: "FallbackGroup", type: "Fallback", all: ["US-Oregon-WG", "DIRECT"])),
            ("DIRECT", ClashProxyInfo(name: "DIRECT", type: "Direct")),
            ("REJECT", ClashProxyInfo(name: "REJECT", type: "Reject"))
        ]

        var timestamp: TimeInterval = 4010
        for (targetName, _) in unsafeOutbounds {
            // Switch target outbound to unsafe type
            await watchdog.updateSettings(makeSettings(outbound: targetName))
            await mockClient.setRules([
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: targetName)
            ])

            let prevCloseCount = await mockClient.closeAllConnectionsCount
            let blockedHealth = await watchdog.pollOnce(now: Date(timeIntervalSince1970: timestamp))
            timestamp += 5
            #expect(!blockedHealth.outboundSafety.isValid)
            #expect(await watchdog.lineDownBlocked == true)
            #expect(await mockClient.closeAllConnectionsCount == prevCloseCount + 1)

            // Restore valid WireGuard leaf -> automatic recovery!
            await watchdog.updateSettings(makeSettings(outbound: "US-Oregon-WG"))
            await mockClient.setRules([
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG")
            ])

            let recoveredHealth = await watchdog.pollOnce(now: Date(timeIntervalSince1970: timestamp))
            timestamp += 5
            #expect(recoveredHealth.outboundSafety == .validProxyLeaf)
            #expect(await watchdog.lineDownBlocked == false)
        }

        let events = await recorder.blockEvents
        #expect(events.count == unsafeOutbounds.count * 2)
        #expect(events.first?.0 == true)
        #expect(events.last?.0 == false)

        let alerts = await recorder.alerts
        #expect(alerts.contains { $0.0 == .outboundFallback })
    }

    @Test("Watchdog triggers rate-limited auto-heal when VPN is active but rules are invalid")
    func autoHealTriggeredAndRateLimited() async {
        let mockClient = MockWatchdogClashClient()
        await mockClient.setRules([ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")])
        let recorder = EventRecorder()

        let watchdog = WatchdogService(
            settings: makeSettings(),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            autoHealCooldownSeconds: 15.0,
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) }
        )

        let t0 = Date(timeIntervalSince1970: 5000)
        let h1 = await watchdog.pollOnce(now: t0)
        #expect(h1.isVPNActive == true)
        #expect(h1.rulesValid == false)
        #expect(await recorder.autoHealEvents.count == 1)

        // Within cooldown: should NOT thrash
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(5.0))
        #expect(await recorder.autoHealEvents.count == 1)

        // After cooldown: allowed again
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(16.0))
        #expect(await recorder.autoHealEvents.count == 2)
    }

    @Test("Watchdog requires 2 consecutive core failures before emitting coreDown alert and resets on recovery")
    func watchdogConsecutiveCoreFailureThreshold() async {
        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) }
        )

        let t0 = Date(timeIntervalSince1970: 5500)
        // First healthy poll
        let healthy = await watchdog.pollOnce(now: t0)
        #expect(healthy.coreReachable == true)
        #expect(await watchdog.consecutiveCoreFailures == 0)

        // 1st API failure: count == 1, NO coreDown alert yet
        await mockClient.setConfigError(ClashAPIError.networkError("connection refused"))
        let fail1 = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        #expect(fail1.coreReachable == false)
        #expect(await watchdog.consecutiveCoreFailures == 1)
        #expect(!(await recorder.alerts).contains { $0.0 == .coreDown })

        // 2nd consecutive API failure: count == 2, coreDown alert fires!
        let fail2 = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(fail2.coreReachable == false)
        #expect(await watchdog.consecutiveCoreFailures == 2)
        #expect((await recorder.alerts).contains { $0.0 == .coreDown })

        // Recovery resets failure count to 0
        await mockClient.setConfigError(nil)
        let recovered = await watchdog.pollOnce(now: t0.addingTimeInterval(1.5))
        #expect(recovered.coreReachable == true)
        #expect(await watchdog.consecutiveCoreFailures == 0)
    }

    @Test("Regression: Watchdog uses DNS disk fallback when Mihomo /configs omits dns, and does not auto-heal valid Mihomo IPCIDR rules")
    func watchdogDNSFallbackAndMihomoIPCIDRNoFalseAlerts() async {
        let mockClient = MockWatchdogClashClient()
        // Simulate real Mihomo v1.19.x /configs (no `dns` object) and /rules (`IPCIDR`, `RuleSet`)
        await mockClient.setConfig(ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: true, stack: "Mixed", autoRoute: true),
            dns: nil
        ))
        await mockClient.setRules([
            ClashRule(type: "IPCIDR", payload: "35.212.194.50/32", proxy: "DIRECT"),
            ClashRule(type: "IPCIDR", payload: "127.0.0.0/8", proxy: "DIRECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps", proxy: "US-Reality"),
            ClashRule(type: "Match", payload: "", proxy: "PROXY")
        ])

        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Reality"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun4", addresses: ["198.18.0.1"])] },
            dnsConfigFallback: { _ in ClashDNSConfig(enable: true, ipv6: false, respectRules: true) },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) }
        )

        let health = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 6000))
        #expect(health.coreReachable == true)
        #expect(health.rulesValid == true)
        #expect(health.ruleValidationIssues.isEmpty)
        #expect(health.dnsRespectRules == true)
        #expect(health.dnsIPv6Enabled == false)
        #expect(health.outboundSafety == .validProxyLeaf)
        #expect(await recorder.autoHealEvents.isEmpty)
        #expect(await recorder.alerts.isEmpty)
    }

    @Test("Regression: Transient /proxies failure or reload window does not falsely trip lineDownBlocked")
    func transientProxiesErrorDoesNotFalseTripLineDownBlock() async {
        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onBlockStateChanged: { blocked, reason in await recorder.recordBlock(blocked, reason) }
        )

        let t0 = Date(timeIntervalSince1970: 7000)
        // Initial healthy poll
        let initial = await watchdog.pollOnce(now: t0)
        #expect(initial.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)

        // Single transient /proxies error preserves valid outboundSafety without closing connections
        await mockClient.setProxiesError(ClashAPIError.timeout)
        let after1Fail = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        #expect(after1Fail.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)
        #expect(await mockClient.closeAllConnectionsCount == 0)

        // During reload suppression, even repeated /proxies failures do not newly trip lineDownBlocked
        await watchdog.beginConfigReload(now: t0.addingTimeInterval(1.0))
        let duringReload = await watchdog.pollOnce(now: t0.addingTimeInterval(1.5))
        #expect(duringReload.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)
        await watchdog.endConfigReload(now: t0.addingTimeInterval(2.0))

        // After cooldown expires, 2 consecutive /proxies errors outside reload DO degrade and block
        let afterCooldown = await watchdog.pollOnce(now: t0.addingTimeInterval(9.0))
        #expect(!afterCooldown.outboundSafety.isValid)
        #expect(await watchdog.lineDownBlocked == true)
        #expect(await mockClient.closeAllConnectionsCount == 1)

        // Recovery clears lineDownBlocked
        await mockClient.setProxiesError(nil)
        let recovered = await watchdog.pollOnce(now: t0.addingTimeInterval(9.5))
        #expect(recovered.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)
        #expect(await recorder.blockEvents.count == 2)
    }

    @Test("W6C: onProxiesUpdated fires on initial load and PROXY.now switch, but skips unchanged polls")
    func proxiesUpdatedDetectsInitialLoadAndNowChangeWithoutRedundantFires() async {
        let mockClient = MockWatchdogClashClient()
        let initialProxies: [String: ClashProxyInfo] = [
            "PROXY": ClashProxyInfo(
                name: "PROXY",
                type: "Selector",
                now: "US-Oregon-WG",
                all: ["US-Oregon-WG", "US-Oregon-Reality"]
            ),
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
            "US-Oregon-Reality": ClashProxyInfo(name: "US-Oregon-Reality", type: "Vless"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct"),
            "REJECT": ClashProxyInfo(name: "REJECT", type: "Reject")
        ]
        await mockClient.setProxies(initialProxies)

        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onProxiesUpdated: { proxies in await recorder.recordProxies(proxies) }
        )

        let t0 = Date(timeIntervalSince1970: 8000)

        // 1. Initial load fires onProxiesUpdated and updates lastProxies
        _ = await watchdog.pollOnce(now: t0)
        #expect(await recorder.proxySnapshots.count == 1)
        #expect(await recorder.proxySnapshots.last?["PROXY"]?.now == "US-Oregon-WG")
        #expect(await watchdog.lastProxies["PROXY"]?.now == "US-Oregon-WG")

        // 2. Unchanged /proxies MUST NOT fire redundantly
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(await recorder.proxySnapshots.count == 1)

        // 3. Switching PROXY.now immediately fires onProxiesUpdated on the very next poll
        var switchedProxies = initialProxies
        switchedProxies["PROXY"] = ClashProxyInfo(
            name: "PROXY",
            type: "Selector",
            now: "US-Oregon-Reality",
            all: ["US-Oregon-WG", "US-Oregon-Reality"]
        )
        await mockClient.setProxies(switchedProxies)

        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(1.5))
        #expect(await recorder.proxySnapshots.count == 2)
        #expect(await recorder.proxySnapshots.last?["PROXY"]?.now == "US-Oregon-Reality")
        #expect(await watchdog.lastProxies["PROXY"]?.now == "US-Oregon-Reality")

        // 4. Subsequent unchanged poll does not fire again
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(await recorder.proxySnapshots.count == 2)
    }

    @Test("W6C: onRunningClientSwitchDetected detects FlClash <-> Clash Verge switch and preserves active client intent")
    func runningClientSwitchDetectionBidirectionalAndRateLimited() async {
        // Pure helper coverage
        let flClashProc = CoreProcessInfo(
            pid: 101,
            command: "/Applications/FlClash.app/Contents/MacOS/FlClashCore -f /tmp/config.yaml",
            clientKind: .flClash
        )
        let vergeProc = CoreProcessInfo(
            pid: 202,
            command: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/verge.sock",
            clientKind: .clashVerge
        )
        let embeddedProc = CoreProcessInfo(
            pid: 303,
            command: "/Library/Application Support/RouteGuard/embedded/mihomo -f /var/run/routeguard-guardian/guard-mihomo-active.yaml",
            clientKind: .routeGuardEmbedded
        )

        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .flClashController, coreProcesses: [vergeProc]) == .vergeController)
        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .vergeController, coreProcesses: [flClashProc]) == .flClashController)
        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .flClashController, coreProcesses: [flClashProc, vergeProc]) == nil)
        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .vergeController, coreProcesses: [flClashProc, vergeProc]) == nil)
        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .flClashController, coreProcesses: [embeddedProc]) == nil)
        #expect(WatchdogService.detectActiveClientSwitch(currentMode: .standaloneCore, coreProcesses: [vergeProc]) == nil)

        // End-to-end WatchdogService test with mutable PS snapshot
        final class MutablePSBox: @unchecked Sendable {
            private let lock = NSLock()
            private var output: String
            init(_ initial: String) { self.output = initial }
            func get() -> String {
                lock.lock()
                defer { lock.unlock() }
                return output
            }
            func set(_ value: String) {
                lock.lock()
                defer { lock.unlock() }
                output = value
            }
        }

        let psBox = MutablePSBox("""
          101 /Applications/FlClash.app/Contents/MacOS/FlClashCore -f /Users/test/config.yaml
          202 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/clash-verge-service/users/501/verge-mihomo.sock
        """)

        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()
        var settings = makeSettings(outbound: "US-Oregon-WG")
        settings.accessMode = .flClashController

        let watchdog = WatchdogService(
            settings: settings,
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in psBox.get() },
            coreProcessScanInterval: 2.0,
            clientSwitchNotificationCooldownSeconds: 3.0,
            onRunningClientSwitchDetected: { mode in await recorder.recordClientSwitch(mode) }
        )

        let t0 = Date(timeIntervalSince1970: 9000)

        // 1. Both FlClash & Verge running + FlClash active (reachable & TUN ON) -> MUST NOT fire because configured FlClash core is active!
        _ = await watchdog.pollOnce(now: t0)
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        #expect(await recorder.detectedClientSwitches.isEmpty)

        // 2. FlClash quits & becomes unreachable, only verge-mihomo remains -> fires .vergeController immediately (even within 2s process scan interval!)
        await mockClient.setConfigError(ClashAPIError.networkError("connection refused"))
        psBox.set("""
          202 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/clash-verge-service/users/501/verge-mihomo.sock
        """)
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(await recorder.detectedClientSwitches == [.vergeController])

        // 3. Rate-limited within 3-second cooldown for the same target mode
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(await recorder.detectedClientSwitches == [.vergeController])

        // 4. Fires again once 3-second cooldown expires
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(4.1))
        #expect(await recorder.detectedClientSwitches == [.vergeController, .vergeController])

        // 5. Switch settings to .vergeController (resets cooldown), then Verge quits & FlClash starts -> fires .flClashController!
        settings.accessMode = .vergeController
        await watchdog.updateSettings(settings)
        psBox.set("""
          101 /Applications/FlClash.app/Contents/MacOS/FlClashCore -f /Users/test/config.yaml
        """)
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(4.6))
        #expect(await recorder.detectedClientSwitches == [.vergeController, .vergeController, .flClashController])
    }

    @Test("W8A: Background client with tun.enable=false + foreign utun is NOT VPN active, emits tunOff, and switches dual-client to active peer")
    func tunConfigDisabledWithForeignUtunIsOfflineAndTriggersDualClientSwitch() async {
        let flClashProc = CoreProcessInfo(
            pid: 101,
            command: "/Applications/FlClash.app/Contents/MacOS/FlClashCore -f /tmp/config.yaml",
            clientKind: .flClash
        )
        let vergeProc = CoreProcessInfo(
            pid: 202,
            command: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/verge.sock",
            clientKind: .clashVerge
        )

        // Pure helper: currentClientInactive == true allows switch even when both processes are running
        #expect(
            WatchdogService.detectActiveClientSwitch(
                currentMode: .flClashController,
                coreProcesses: [flClashProc, vergeProc],
                currentClientInactive: true
            ) == .vergeController
        )
        #expect(
            WatchdogService.detectActiveClientSwitch(
                currentMode: .vergeController,
                coreProcesses: [flClashProc, vergeProc],
                currentClientInactive: true
            ) == .flClashController
        )
        #expect(
            WatchdogService.detectActiveClientSwitch(
                currentMode: .flClashController,
                coreProcesses: [flClashProc],
                currentClientInactive: true
            ) == nil
        )

        // End-to-end: FlClash stays open with tun.enable=false while Clash Verge owns active utun5
        let mockClient = MockWatchdogClashClient()
        await mockClient.setConfig(ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: false, stack: "gvisor", autoRoute: true),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
        ))
        let recorder = EventRecorder()
        var settings = makeSettings(outbound: "US-Oregon-WG")
        settings.accessMode = .flClashController

        let dualPS = """
          101 /Applications/FlClash.app/Contents/MacOS/FlClashCore -f /Users/test/config.yaml
          202 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/clash-verge-service/users/501/verge-mihomo.sock
        """
        let watchdog = WatchdogService(
            settings: settings,
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in dualPS },
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) },
            onRunningClientSwitchDetected: { mode in await recorder.recordClientSwitch(mode) }
        )

        let health = await watchdog.pollOnce(now: Date(timeIntervalSince1970: 9100))
        #expect(health.coreReachable == true)
        #expect(health.tunConfigEnabled == false)
        #expect(health.tunInterfaceActive == true)
        #expect(health.isEffectiveTUNActive == false)
        #expect(health.isVPNActive == false)
        #expect(health.isFullyProtected == false)

        let live = await watchdog.liveVPNStatus()
        #expect(live.isVPNActive == false)
        #expect(live.isFullyHealthy == false)

        let alerts = await recorder.alerts
        #expect(alerts.contains { $0.0 == .tunOff && $0.1.contains("tun.enable=false") })
        #expect(await recorder.autoHealEvents.isEmpty)
        #expect(await recorder.detectedClientSwitches == [.vergeController])
    }

    @Test("W8A: updateExpectedRuleCounts detects stale managed-apps ruleCount and triggers auto-heal")
    func expectedRuleCountDetectsStaleProviderAndTriggersAutoHeal() async {
        let mockClient = MockWatchdogClashClient()
        await mockClient.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 1)
        ])

        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            autoHealCooldownSeconds: 15.0,
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) }
        )

        await watchdog.updateExpectedRuleCounts(managed: 10, block: 0)

        let t0 = Date(timeIntervalSince1970: 9200)
        let staleHealth = await watchdog.pollOnce(now: t0)
        #expect(staleHealth.isVPNActive == true)
        #expect(staleHealth.rulesValid == false)
        #expect(staleHealth.ruleValidationIssues.contains { $0.contains("managed-apps") && $0.contains("1") && $0.contains("10") })
        #expect(await recorder.autoHealEvents.count == 1)

        // Providers with nil ruleCount remain compatible (no false failure)
        await mockClient.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: nil),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: nil)
        ])
        let nilCountHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(nilCountHealth.rulesValid == true)

        // Full ruleCount recovers rulesValid
        await mockClient.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 10)
        ])
        let recoveredHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(recoveredHealth.rulesValid == true)
        #expect(recoveredHealth.isFullyProtected == true)

        // When blockAllManaged is enabled, insufficient managed-apps-block ruleCount is also caught
        var blockedSettings = makeSettings(outbound: "US-Oregon-WG")
        blockedSettings.blockAllManaged = true
        await watchdog.updateSettings(blockedSettings)
        await watchdog.updateExpectedRuleCounts(managed: 10, block: 4)
        let staleBlockHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(20.0))
        #expect(staleBlockHealth.rulesValid == false)
        #expect(staleBlockHealth.ruleValidationIssues.contains { $0.contains("managed-apps-block") && $0.contains("4") })
        #expect(await recorder.autoHealEvents.count == 2)
    }

    @Test("W9B: masterEnabled=false clears lineDownBlocked, suppresses alerts/auto-heal, and masterEnabled=true resets auto-heal cooldown")
    func masterOffQuiescenceAndMasterOnResetsCooldown() async {
        let mockClient = MockWatchdogClashClient()
        await mockClient.setRules([
            ClashRule(type: "IP-CIDR", payload: "198.51.100.10/32", proxy: "DIRECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "SelectorGroup"),
            ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
        ])
        let recorder = EventRecorder()

        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "SelectorGroup"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            autoHealCooldownSeconds: 15.0,
            onBlockStateChanged: { blocked, reason in await recorder.recordBlock(blocked, reason) },
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) }
        )

        let t0 = Date(timeIntervalSince1970: 9300)
        // 1. Trigger lineDownBlocked while masterEnabled == true (rulesValid is true, so 0 auto-heals)
        let initial = await watchdog.pollOnce(now: t0)
        #expect(!initial.outboundSafety.isValid)
        #expect(initial.rulesValid == true)
        #expect(await watchdog.lineDownBlocked == true)
        #expect(await recorder.blockEvents.count == 1)
        #expect(await recorder.autoHealEvents.isEmpty)

        // 2. Turn masterEnabled -> false: immediately clears lineDownBlocked and notifies callback
        var masterOffSettings = makeSettings(outbound: "US-Oregon-WG")
        masterOffSettings.masterEnabled = false
        await watchdog.updateSettings(masterOffSettings)
        #expect(await watchdog.lineDownBlocked == false)
        #expect(await watchdog.lineDownReason == nil)
        #expect(await recorder.blockEvents.count == 2)
        #expect(await recorder.blockEvents.last?.0 == false)
        #expect(await recorder.blockEvents.last?.1 == "围栏总开关已关闭")

        // 3a. Poll while masterEnabled == false with tun.enable=false, invalid rules, and unsafe outbound:
        // health still updates accurately, but lineDownBlocked stays false and NO tun_off/rule_missing/outbound_fallback or auto-heal fires
        await mockClient.setConfig(ClashConfig(
            mode: "global",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: false, stack: "gvisor", autoRoute: true),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
        ))
        await mockClient.setRules([ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")])
        await mockClient.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 0)
        ])
        masterOffSettings.wgOutboundName = "SelectorGroup"
        await watchdog.updateSettings(masterOffSettings)

        let alertCountBeforeOffPoll = await recorder.alerts.count
        let offHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(offHealth.coreReachable == true)
        #expect(offHealth.tunConfigEnabled == false)
        #expect(offHealth.isRuleMode == false)
        #expect(offHealth.rulesValid == false)
        #expect(await watchdog.lineDownBlocked == false)
        #expect(await recorder.autoHealEvents.isEmpty)
        #expect(await recorder.alerts.count == alertCountBeforeOffPoll)

        // 3b. Even when VPN is active while masterEnabled == false, no rule_missing alert or auto-heal fires
        await mockClient.setConfig(ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: true, stack: "gvisor", autoRoute: true),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
        ))
        let offWithVPNHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(1.5))
        #expect(offWithVPNHealth.isVPNActive == true)
        #expect(offWithVPNHealth.rulesValid == false)
        #expect(await recorder.autoHealEvents.isEmpty)
        #expect(await recorder.alerts.count == alertCountBeforeOffPoll)

        // 4. Turn masterEnabled -> true while VPN is already ON: masterEnabled transition resets cooldown and auto-heal fires immediately
        var masterOnSettings = makeSettings(outbound: "US-Oregon-WG")
        masterOnSettings.masterEnabled = true
        await watchdog.updateSettings(masterOnSettings)
        await watchdog.updateExpectedRuleCounts(managed: 11, block: 0)
        let onHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(onHealth.isVPNActive == true)
        #expect(onHealth.rulesValid == false)
        #expect(await recorder.autoHealEvents.count == 1)
    }

    @Test("W9B: VPN OFF -> ON transition resets auto-heal cooldown and fires immediately on first VPN-ON poll")
    func vpnOffToOnTransitionHealsImmediatelyWithinCooldown() async {
        let mockClient = MockWatchdogClashClient()
        await mockClient.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 0)
        ])
        let recorder = EventRecorder()

        final class MutableTUNBox: @unchecked Sendable {
            private let lock = NSLock()
            private var active: Bool
            init(_ active: Bool) { self.active = active }
            func get() -> [TUNInterfaceInspector.TUNInterfaceInfo] {
                lock.lock()
                defer { lock.unlock() }
                return active ? [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] : []
            }
            func set(_ active: Bool) {
                lock.lock()
                self.active = active
                lock.unlock()
            }
        }
        let tunBox = MutableTUNBox(true)

        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { tunBox.get() },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            autoHealCooldownSeconds: 15.0,
            onAutoHealNeeded: { reasons in await recorder.recordAutoHeal(reasons) }
        )
        await watchdog.updateExpectedRuleCounts(managed: 11, block: 0)

        let t0 = Date(timeIntervalSince1970: 9400)
        // 1. First poll: VPN is ON with stale rules -> auto-heal #1 fires (starts 15s cooldown)
        _ = await watchdog.pollOnce(now: t0)
        #expect(await recorder.autoHealEvents.count == 1)

        // 2. Same VPN-ON state within 15s cooldown -> still rate-limited
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(await recorder.autoHealEvents.count == 1)

        // 3. VPN turns OFF (tun.enable=false & utun disappears)
        tunBox.set(false)
        await mockClient.setConfig(ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: false, stack: "gvisor", autoRoute: true),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
        ))
        let offHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(offHealth.isVPNActive == false)

        // 4. VPN turns ON just 3 seconds after auto-heal #1 (well inside 15s cooldown!)
        // Must reset lastAutoHealAt and fire auto-heal #2 immediately on this very first VPN-ON poll!
        tunBox.set(true)
        await mockClient.setConfig(ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            allowLan: false,
            tun: ClashTUNConfig(enable: true, stack: "gvisor", autoRoute: true),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true)
        ))
        let backOnHealth = await watchdog.pollOnce(now: t0.addingTimeInterval(3.0))
        #expect(backOnHealth.isVPNActive == true)
        #expect(backOnHealth.rulesValid == false)
        #expect(await recorder.autoHealEvents.count == 2)
    }

    @Test("W6C: updateClient resets lastProxies so switching client immediately emits fresh proxy snapshot")
    func updateClientResetsLastProxiesAndEmitsFreshSnapshot() async {
        let clientA = MockWatchdogClashClient()
        let clientB = MockWatchdogClashClient()
        let sharedProxies: [String: ClashProxyInfo] = [
            "PROXY": ClashProxyInfo(name: "PROXY", type: "Selector", now: "US-Oregon-WG", all: ["US-Oregon-WG"]),
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]
        await clientA.setProxies(sharedProxies)
        await clientB.setProxies(sharedProxies)

        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: clientA,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onProxiesUpdated: { proxies in await recorder.recordProxies(proxies) }
        )

        let t0 = Date(timeIntervalSince1970: 9500)
        _ = await watchdog.pollOnce(now: t0)
        #expect(await recorder.proxySnapshots.count == 1)

        // Same client, unchanged proxies -> no redundant emission
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        #expect(await recorder.proxySnapshots.count == 1)

        // Switching to clientB resets lastProxies -> emits immediately on next poll even with identical proxy names
        await watchdog.updateClient(clientB)
        #expect(await watchdog.lastProxies.isEmpty)

        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(await recorder.proxySnapshots.count == 2)
        #expect(await watchdog.lastProxies == sharedProxies)
    }

    @Test("W6C: Explicit unsafe outbound blocks immediately during reload, and updateSettings resets stale proxy error counter")
    func failClosedOutboundAndUpdateSettingsResetsStaleErrors() async {
        let mockClient = MockWatchdogClashClient()
        let recorder = EventRecorder()
        let watchdog = WatchdogService(
            settings: makeSettings(outbound: "US-Oregon-WG"),
            clashClient: mockClient,
            tunInspector: { [TUNInterfaceInspector.TUNInterfaceInfo(name: "utun5", addresses: ["198.18.0.1"])] },
            coreMonitor: CoreProcessMonitor { _, _ in "" },
            onBlockStateChanged: { blocked, reason in await recorder.recordBlock(blocked, reason) },
            onAlert: { type, detail in await recorder.recordAlert(type, detail) }
        )

        let t0 = Date(timeIntervalSince1970: 9800)

        // 1. Healthy baseline
        let h0 = await watchdog.pollOnce(now: t0)
        #expect(h0.outboundSafety == .validProxyLeaf)

        // 2. One transient /proxies error, then user changes outbound -> stale failure counter resets
        await mockClient.setProxiesError(ClashAPIError.timeout)
        _ = await watchdog.pollOnce(now: t0.addingTimeInterval(0.5))
        #expect(await watchdog.lineDownBlocked == false)

        await watchdog.updateSettings(makeSettings(outbound: "US-Reality"))
        // First transient error after updateSettings must NOT combine with the stale error from the old outbound
        let afterSwitch1Fail = await watchdog.pollOnce(now: t0.addingTimeInterval(1.0))
        #expect(afterSwitch1Fail.outboundSafety == .validProxyLeaf)
        #expect(await watchdog.lineDownBlocked == false)

        // 3. Even inside reload suppression, an explicitly unsafe strategy group MUST block immediately!
        await mockClient.setProxiesError(nil)
        await watchdog.beginConfigReload(now: t0.addingTimeInterval(1.5))
        await watchdog.updateSettings(makeSettings(outbound: "SelectorGroup"))
        let unsafeDuringReload = await watchdog.pollOnce(now: t0.addingTimeInterval(2.0))
        #expect(!unsafeDuringReload.outboundSafety.isValid)
        #expect(await watchdog.lineDownBlocked == true)
        #expect(await mockClient.closeAllConnectionsCount == 1)
        #expect(await recorder.blockEvents.last?.0 == true)
        #expect((await recorder.alerts).contains { $0.0 == .outboundFallback })
    }

    @Test("CoreProcessMonitor distinguishes external Clash cores from embedded RouteGuard mihomo")
    func coreProcessMonitorClassification() {
        let samplePS = """
          101 /Applications/FlClash.app/Contents/MacOS/FlClashCore -f /Users/test/config.yaml
          202 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo -u /var/run/clash-verge-service/users/501/verge-mihomo.sock
          203 /Applications/Clash Verge.app/Contents/MacOS/verge-mihomo-alpha -d /Users/test/verge
          204 /Applications/Clash Verge.app/Contents/MacOS/clash-verge
          305 /opt/homebrew/bin/mihomo -d /Users/test/.config/mihomo
          406 /Library/Application Support/RouteGuard/embedded/mihomo -f /var/run/routeguard-guardian/guard-mihomo-active.yaml
          407 /usr/local/bin/guard-mihomo -f /var/run/routeguard-guardian/guard-mihomo-idle.yaml
          508 /usr/bin/grep mihomo
          509 /bin/cat /Library/Application Support/RouteGuard/embedded/mihomo
        """

        let monitor = CoreProcessMonitor { _, _ in samplePS }
        let external = monitor.detectCoreProcesses(includeEmbedded: false)
        #expect(external.map(\.pid) == [101, 202, 203, 204, 305])
        #expect(external[0].clientKind == .flClash)
        #expect(external[1].clientKind == .clashVerge)
        #expect(external[2].clientKind == .clashVerge)
        #expect(external[3].clientKind == .clashVerge)
        #expect(external[4].clientKind == .mihomo)

        let all = monitor.detectAllCoreProcesses()
        #expect(all.map(\.pid) == [101, 202, 203, 204, 305, 406, 407])
        #expect(all[5].clientKind == .routeGuardEmbedded)
        #expect(all[5].isEmbeddedGuardian == true)
        #expect(all[6].clientKind == .routeGuardEmbedded)
    }

    @Test("K5: ProcessController protects system/Clash paths, inspects PIDs read-only, and contains ZERO kill/freeze logic")
    func processControllerK5Compliance() throws {
        // Protected system & Clash paths
        #expect(ProcessController.isProtectedSystemOrClashPath("/System/Library/CoreServices/Finder.app"))
        #expect(ProcessController.isProtectedSystemOrClashPath("/Applications/FlClash.app"))
        #expect(ProcessController.isProtectedSystemOrClashPath("/Applications/Clash Verge.app"))
        #expect(ProcessController.isProtectedSystemOrClashPath("/Applications/RouteGuard.app"))
        #expect(!ProcessController.isProtectedSystemOrClashPath("/Applications/Google Chrome.app"))

        // Read-only PID inspection
        let chrome = ManagedApp(
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app",
            extraPaths: ["/usr/local/bin/chrome-helper-cli"]
        )
        let snapshot = [
            RunningProcessInfo(pid: 1000, executablePath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            RunningProcessInfo(pid: 1001, executablePath: "/Applications/Google Chrome.app/Contents/Frameworks/Helper.app/Contents/MacOS/Helper"),
            RunningProcessInfo(pid: 1002, executablePath: "/Applications/Safari.app/Contents/MacOS/Safari"),
            RunningProcessInfo(pid: 1003, executablePath: "/usr/local/bin/chrome-helper-cli")
        ]
        #expect(ProcessController.runningPIDs(for: chrome, in: snapshot) == [1000, 1001, 1003])
        #expect(ProcessController.isAppRunning(chrome, in: snapshot))

        // Static compliance check on ProcessController.swift: zero kill/freeze/quit logic
        let fileURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent() // RouteGuardTests
            .deletingLastPathComponent() // Tests
            .deletingLastPathComponent() // repo root
            .appendingPathComponent("Sources/RouteGuardCore/Watchdog/ProcessController.swift")
        let source = try String(contentsOf: fileURL, encoding: .utf8)
        let forbiddenTokens = ["SIGSTOP", "SIGCONT", "SIGTERM", "SIGKILL", "freeze", "quit", "kill(", "terminate("]
        for token in forbiddenTokens {
            #expect(!source.localizedCaseInsensitiveContains(token), "Forbidden K5 token '\(token)' found in ProcessController.swift")
        }
    }

    @Test("GuardianIPCClient communicates over Unix Domain Socket using NDJSON framing")
    func guardianIPCClientUnixSocketRoundTrip() async throws {
        let socketPath = "/tmp/rg-ipc-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(socketPath) }

        let serverFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(serverFD >= 0)
        defer { _ = Darwin.close(serverFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buffer in
            buffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() { buffer[i] = b }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(serverFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        #expect(Darwin.listen(serverFD, 4) == 0)

        let serverTask = Task.detached {
            // Serve 4 sequential requests (syncConfig, fetchStatus, flushDNS, shutdown)
            for idx in 0..<4 {
                let clientFD = Darwin.accept(serverFD, nil, nil)
                guard clientFD >= 0 else { break }
                defer { _ = Darwin.close(clientFD) }

                var buf = [UInt8](repeating: 0, count: 8192)
                let n = Darwin.recv(clientFD, &buf, buf.count, 0)
                guard n > 0 else { continue }
                let lineData = Data(buf[0..<n].prefix { $0 != 0x0A })
                guard let req = try? JSONDecoder().decode(GuardianIPCRequest.self, from: lineData) else {
                    continue
                }

                let status: GuardianStatus?
                switch req.command {
                case .syncConfig(let cfg):
                    status = GuardianStatus(
                        state: cfg.vpnHealthy ? .yieldedToVPN : .blocking,
                        daemonPID: 9999,
                        mihomoRunning: true,
                        routesInstalled: !cfg.vpnHealthy,
                        tunActive: !cfg.vpnHealthy
                    )
                case .status, .flushDNS:
                    status = GuardianStatus(state: .blocking, daemonPID: 9999, routesInstalled: true, tunActive: true)
                case .shutdown:
                    status = nil
                }

                let resp = GuardianIPCResponse(requestID: req.requestID, ok: true, status: status)
                let encoder = JSONEncoder()
                if idx == 1 {
                    encoder.dateEncodingStrategy = .iso8601
                }
                if var encoded = try? encoder.encode(resp) {
                    encoded.append(0x0A)
                    _ = encoded.withUnsafeBytes { raw in
                        Darwin.send(clientFD, raw.baseAddress!, raw.count, 0)
                    }
                }
            }
        }

        let client = GuardianIPCClient(socketPath: socketPath, ioTimeoutSeconds: 5.0)
        let synced = try await client.syncConfig(GuardianConfig(masterEnabled: true, vpnHealthy: false))
        #expect(synced.state == .blocking)
        #expect(synced.daemonPID == 9999)
        #expect(synced.routesInstalled == true)

        let fetched = try await client.fetchStatus()
        #expect(fetched.state == .blocking)
        #expect(fetched.tunActive == true)

        let flushed = try await client.flushDNS()
        #expect(flushed?.state == .blocking)

        try await client.shutdown()

        await serverTask.value
    }

    @Test("GuardianInstaller stages in non-TCC temp dir, checks SHA-256, removes legacy LaunchDaemon, and never installs LaunchDaemon")
    func guardianInstallerNonResidentAndUpdateDetection() async throws {
        let fm = FileManager.default
        let root = URL(fileURLWithPath: "/tmp/rg-installer-test-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        // Build a fake .app bundle with Contents/Helpers/RouteGuardDaemon & mihomo
        let appBundle = root.appendingPathComponent("RouteGuard.app", isDirectory: true)
        let helpersDir = appBundle.appendingPathComponent("Contents/Helpers", isDirectory: true)
        try fm.createDirectory(at: helpersDir, withIntermediateDirectories: true)

        let bundledDaemon = helpersDir.appendingPathComponent("RouteGuardDaemon")
        let bundledMihomo = helpersDir.appendingPathComponent("mihomo")
        try Data("#!/bin/sh\necho daemon-v1\n".utf8).write(to: bundledDaemon)
        try Data("#!/bin/sh\necho mihomo-v1\n".utf8).write(to: bundledMihomo)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bundledDaemon.path)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: bundledMihomo.path)

        let embeddedDir = root.appendingPathComponent("embedded", isDirectory: true)
        let paths = GuardianInstaller.Paths(
            embeddedDirectory: embeddedDir.path,
            installedDaemonPath: embeddedDir.appendingPathComponent("RouteGuardDaemon").path,
            installedMihomoPath: embeddedDir.appendingPathComponent("mihomo").path,
            daemonSocketPath: root.appendingPathComponent("routeguard-daemon.sock").path,
            guardianRuntimeDirectory: root.appendingPathComponent("guardian-run").path,
            legacyLaunchDaemonPlist: root.appendingPathComponent("com.routeguard.daemon.plist").path,
            stagingParentDirectory: root.path
        )

        final class ScriptCapture: @unchecked Sendable {
            var scripts: [String] = []
        }
        let capture = ScriptCapture()

        let installer = GuardianInstaller(paths: paths) { script in
            capture.scripts.append(script)
        }

        let bundleEnv = AppBundleEnvironment(bundlePath: appBundle.path)
        #expect(!installer.isInstalled())
        #expect(installer.installationState(bundleEnv: bundleEnv) == .notInstalled)

        try installer.installEmbeddedGuardian(from: bundleEnv)
        #expect(capture.scripts.count == 1)

        let installScript = capture.scripts[0]
        // Verifies SHA-256, sets 04750 on daemon & 0750 on mihomo, removes legacy plist, and NEVER creates a LaunchDaemon
        #expect(installScript.contains("shasum -a 256"))
        #expect(installScript.contains("chmod 04750"))
        #expect(installScript.contains("chmod 0750"))
        #expect(installScript.contains("launchctl bootout"))
        #expect(installScript.contains("rm -f"))
        #expect(!installScript.contains("launchctl bootstrap"))
        #expect(!installScript.contains("launchctl load"))
        #expect(!installScript.contains("KeepAlive"))

        // Simulate installed files matching bundled files -> up to date
        try fm.createDirectory(at: embeddedDir, withIntermediateDirectories: true)
        try fm.copyItem(at: bundledDaemon, to: URL(fileURLWithPath: paths.installedDaemonPath))
        try fm.copyItem(at: bundledMihomo, to: URL(fileURLWithPath: paths.installedMihomoPath))
        #expect(installer.isInstalled())
        #expect(!installer.needsBinaryUpdate(bundleEnv: bundleEnv))
        #expect(installer.installationState(bundleEnv: bundleEnv) == .installedUpToDate)

        // Update bundled daemon -> needsBinaryUpdate becomes true
        try Data("#!/bin/sh\necho daemon-v2\n".utf8).write(to: bundledDaemon)
        #expect(installer.needsBinaryUpdate(bundleEnv: bundleEnv))
        #expect(installer.installationState(bundleEnv: bundleEnv) == .updateRequired)

        // Revoke authorization sends shutdown + single admin cleanup script
        let mockIPC = MockGuardianIPC()
        try await installer.revokeAuthorization(ipcClient: mockIPC)
        #expect(await mockIPC.shutdownCalled == true)
        #expect(capture.scripts.count == 2)
        let revokeScript = capture.scripts[1]
        #expect(revokeScript.contains(paths.embeddedDirectory))
        #expect(revokeScript.contains(paths.guardianRuntimeDirectory))
        #expect(revokeScript.contains(paths.daemonSocketPath))
        #expect(revokeScript.contains(paths.legacyLaunchDaemonPlist))
    }

    @Test("W10A: buildInstallShellScript & buildRevokeShellScript stop exact-path daemon, clean stale socket, verify SHA-256 & 04750, and install zero LaunchDaemons")
    func guardianInstallerScriptsStopExactDaemonAndCleanSocket() throws {
        let fm = FileManager.default
        let root = URL(fileURLWithPath: "/tmp/rg-w10a-scripts-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let embeddedDir = root.appendingPathComponent("Application Support/RouteGuard/embedded", isDirectory: true)
        let installedDaemonPath = embeddedDir.appendingPathComponent("RouteGuardDaemon").path
        let installedMihomoPath = embeddedDir.appendingPathComponent("mihomo").path
        let socketPath = root.appendingPathComponent("routeguard-daemon.sock").path
        let runtimeDir = root.appendingPathComponent("guardian-run").path
        let legacyPlist = root.appendingPathComponent("com.routeguard.daemon.plist").path

        let paths = GuardianInstaller.Paths(
            embeddedDirectory: embeddedDir.path,
            installedDaemonPath: installedDaemonPath,
            installedMihomoPath: installedMihomoPath,
            daemonSocketPath: socketPath,
            guardianRuntimeDirectory: runtimeDir,
            legacyLaunchDaemonPlist: legacyPlist,
            stagingParentDirectory: root.path
        )
        let installer = GuardianInstaller(paths: paths)

        let installScript = installer.buildInstallShellScript(
            stagedDaemonPath: "/tmp/staged/RouteGuardDaemon",
            daemonSHA256: String(repeating: "a", count: 64),
            stagedMihomo: (path: "/tmp/staged/mihomo", sha256: String(repeating: "b", count: 64))
        )
        let revokeScript = installer.buildRevokeShellScript()

        // Install script checks
        #expect(installScript.hasPrefix("set -euo pipefail\n"))
        #expect(installScript.contains("/bin/ps -axo pid=,args="))
        #expect(installScript.contains("/usr/bin/awk"))
        #expect(installScript.contains("/bin/kill -TERM"))
        #expect(installScript.contains("/bin/kill -KILL"))
        #expect(installScript.contains("[ -S '\(socketPath)' ]"))
        #expect(installScript.contains("/bin/rm -f '\(socketPath)'"))
        #expect(installScript.contains("shasum -a 256"))
        #expect(installScript.contains("chown root:admin"))
        #expect(installScript.contains("chmod 04750"))
        #expect(installScript.contains("chmod 0750"))
        #expect(installScript.contains("/bin/mv -f"))
        #expect(installScript.contains("com.routeguard.daemon.plist"))
        #expect(!installScript.contains("launchctl bootstrap"))
        #expect(!installScript.contains("launchctl load"))
        #expect(!installScript.contains("KeepAlive"))

        // Cleanup must run BEFORE copying/moving new binaries
        let psRangeInstall = try #require(installScript.range(of: "/bin/ps -axo pid=,args="))
        let cpRangeInstall = try #require(installScript.range(of: "/bin/cp -f"))
        let mvRangeInstall = try #require(installScript.range(of: "/bin/mv -f"))
        #expect(psRangeInstall.lowerBound < cpRangeInstall.lowerBound)
        #expect(psRangeInstall.lowerBound < mvRangeInstall.lowerBound)

        // Revoke script checks
        #expect(revokeScript.hasPrefix("set -euo pipefail\n"))
        #expect(revokeScript.contains("/bin/ps -axo pid=,args="))
        #expect(revokeScript.contains("/bin/kill -TERM"))
        #expect(revokeScript.contains("/bin/kill -KILL"))
        #expect(revokeScript.contains("[ -S '\(socketPath)' ]"))
        #expect(revokeScript.contains("com.routeguard.daemon.plist"))
        #expect(!revokeScript.contains("launchctl bootstrap"))
        #expect(!revokeScript.contains("launchctl load"))

        let psRangeRevoke = try #require(revokeScript.range(of: "/bin/ps -axo pid=,args="))
        let rmDirRangeRevoke = try #require(revokeScript.range(of: "/bin/rm -rf"))
        #expect(psRangeRevoke.lowerBound < rmDirRangeRevoke.lowerBound)

        // Create a real AF_UNIX socket and verify stopInstalledDaemonSnippet removes it cleanly under /bin/bash
        let sockFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(sockFD >= 0)
        defer { _ = Darwin.close(sockFD) }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let sockBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { buffer in
            buffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in sockBytes.enumerated() { buffer[i] = b }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.bind(sockFD, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        #expect(fm.fileExists(atPath: socketPath))

        let snippet = "set -euo pipefail\n" + installer.stopInstalledDaemonSnippet()
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/bin/bash")
        proc.arguments = ["-c", snippet]
        try proc.run()
        proc.waitUntilExit()
        #expect(proc.terminationStatus == 0)
        #expect(!fm.fileExists(atPath: socketPath))

        // Verify the embedded awk matcher matches ONLY exact paths (even with spaces), never prefix-similar or grep processes
        let snippetLines = installer.stopInstalledDaemonSnippet()
        let awkScriptStart = try #require(snippetLines.range(of: "RG_TARGET=\"$RG_TARGET_DAEMON\" /usr/bin/awk '"))
        let awkScriptEnd = try #require(snippetLines.range(of: "' || true)", range: awkScriptStart.upperBound..<snippetLines.endIndex))
        let awkBody = String(snippetLines[awkScriptStart.upperBound..<awkScriptEnd.lowerBound])

        let fakePS = """
          1001 \(installedDaemonPath) --embedded --parent-pid 99
          1002 \(installedDaemonPath)
          1003 \(installedDaemonPath)Helper --flag
          1004 /usr/bin/grep \(installedDaemonPath)
        """
        let awkProc = Process()
        awkProc.executableURL = URL(fileURLWithPath: "/usr/bin/awk")
        awkProc.arguments = [awkBody]
        var env = ProcessInfo.processInfo.environment
        env["RG_TARGET"] = installedDaemonPath
        awkProc.environment = env

        let inPipe = Pipe()
        let outPipe = Pipe()
        awkProc.standardInput = inPipe
        awkProc.standardOutput = outPipe
        try awkProc.run()
        try inPipe.fileHandleForWriting.write(contentsOf: Data(fakePS.utf8))
        try inPipe.fileHandleForWriting.close()
        let awkOut = String(decoding: outPipe.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        awkProc.waitUntilExit()
        #expect(awkProc.terminationStatus == 0)
        let matchedPIDs = awkOut.split(whereSeparator: \.isNewline).map(String.init)
        #expect(matchedPIDs == ["1001", "1002"])
    }

    @Test("W10A: stopDaemonGracefully returns within bounded time when IPC shutdown throws/hangs and child ignores SIGTERM")
    func stopDaemonGracefullyDoesNotDeadlockOnSetuidOrHangingShutdown() async throws {
        let fm = FileManager.default
        let root = URL(fileURLWithPath: "/tmp/rg-w10a-stop-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let daemonPath = root.appendingPathComponent("RouteGuardDaemon").path
        let stubScript = "#!/bin/sh\ntrap '' TERM\n/bin/sleep 30\n"
        try Data(stubScript.utf8).write(to: URL(fileURLWithPath: daemonPath))
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: daemonPath)

        let paths = GuardianInstaller.Paths(
            embeddedDirectory: root.path,
            installedDaemonPath: daemonPath,
            installedMihomoPath: root.appendingPathComponent("mihomo").path,
            daemonSocketPath: root.appendingPathComponent("rg.sock").path,
            guardianRuntimeDirectory: root.appendingPathComponent("run").path,
            legacyLaunchDaemonPlist: root.appendingPathComponent("legacy.plist").path,
            stagingParentDirectory: root.path
        )
        let installer = GuardianInstaller(paths: paths)

        // Case 1: IPC shutdown throws AND child ignores SIGTERM (simulating UID 501 -> setuid(0) EPERM)
        let pid1 = try #require(try installer.startDaemonIfInstalled(parentPID: getpid()))
        defer { _ = Darwin.kill(pid1, SIGKILL) }
        #expect(installer.runningChildPID() == pid1)

        let t0 = Date()
        await installer.stopDaemonGracefully(ipcClient: FailingShutdownGuardianIPC(), timeoutSeconds: 0.25)
        let elapsed1 = Date().timeIntervalSince(t0)

        #expect(elapsed1 < 2.0)
        #expect(installer.runningChildPID() == nil)
        _ = Darwin.kill(pid1, SIGKILL)

        // Case 2: IPC shutdown hangs AND child ignores SIGTERM -> still bounded (no 5s+ or infinite hang)
        let pid2 = try #require(try installer.startDaemonIfInstalled(parentPID: getpid()))
        defer { _ = Darwin.kill(pid2, SIGKILL) }
        #expect(installer.runningChildPID() == pid2)

        let t1 = Date()
        await installer.stopDaemonGracefully(ipcClient: HangingShutdownGuardianIPC(), timeoutSeconds: 0.25)
        let elapsed2 = Date().timeIntervalSince(t1)

        #expect(elapsed2 < 2.0)
        #expect(installer.runningChildPID() == nil)
        _ = Darwin.kill(pid2, SIGKILL)
    }
}
