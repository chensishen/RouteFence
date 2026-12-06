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

    func recordBlock(_ blocked: Bool, _ reason: String?) {
        blockEvents.append((blocked, reason))
    }

    func recordAutoHeal(_ reasons: [String]) {
        autoHealEvents.append(reasons)
    }

    func recordAlert(_ type: AlertType, _ detail: String) {
        alerts.append((type, detail))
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
}
