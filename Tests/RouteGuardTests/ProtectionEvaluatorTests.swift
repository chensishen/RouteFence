import Foundation
import Testing
@testable import RouteGuardCore

@Suite("ProtectionEvaluator Tests")
struct ProtectionEvaluatorTests {
    private func makeHealthyStatus(
        coreReachable: Bool = true,
        tunConfigEnabled: Bool = true,
        tunInterfaceActive: Bool = true,
        mode: String = "rule",
        rulesValid: Bool = true,
        ruleValidationIssues: [String] = [],
        ipv6Enabled: Bool = false,
        dnsRespectRules: Bool = true,
        dnsIPv6Enabled: Bool = false,
        outboundSafety: OutboundSafetyStatus = .validProxyLeaf,
        outboundDelayMs: Int? = 42,
        outboundDelayError: String? = nil
    ) -> HealthStatus {
        HealthStatus(
            coreReachable: coreReachable,
            tunConfigEnabled: tunConfigEnabled,
            tunInterfaceActive: tunInterfaceActive,
            tunAddresses: tunInterfaceActive ? ["198.18.0.1"] : [],
            mode: mode,
            rulesValid: rulesValid,
            ruleValidationIssues: ruleValidationIssues,
            ipv6Enabled: ipv6Enabled,
            dnsRespectRules: dnsRespectRules,
            dnsIPv6Enabled: dnsIPv6Enabled,
            findProcessMode: "always",
            outboundSafety: outboundSafety,
            outboundDelayMs: outboundDelayMs,
            outboundDelayError: outboundDelayError
        )
    }

    private func makeSettings(
        masterEnabled: Bool = true,
        blockAllManaged: Bool = false,
        onCoreDown: CoreDownAction = .blockNetwork,
        wgOutboundName: String = "US-Oregon-WG"
    ) -> AppSettings {
        AppSettings(
            wgOutboundName: wgOutboundName,
            onCoreDown: onCoreDown,
            masterEnabled: masterEnabled,
            blockAllManaged: blockAllManaged
        )
    }

    private func makeBlockingGuardian(
        tunActive: Bool = true,
        routesInstalled: Bool = true,
        lastError: String? = nil
    ) -> GuardianStatus {
        GuardianStatus(
            state: .blocking,
            daemonPID: 4321,
            mihomoPID: 4322,
            mihomoRunning: true,
            routesInstalled: routesInstalled,
            ipv6RoutesInstalled: false,
            tunActive: tunActive,
            lastError: lastError
        )
    }

    @Test("Normal healthy state produces green light and routed badge")
    func normalHealthyState() {
        let settings = makeSettings()
        let health = makeHealthyStatus()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")

        let eval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: health,
            guardianStatus: GuardianStatus(state: .yieldedToVPN)
        )

        #expect(eval.state == .normal)
        #expect(eval.statusLight == .green)
        #expect(eval.warnings.isEmpty)
        #expect(!eval.shouldBlockLine)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings) == .routed)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings, hasAppAnomaly: true) == .lineAnomaly)
    }

    @Test("Paused master switch yields yellow light and outsideFence badge")
    func pausedMasterSwitch() {
        let settings = makeSettings(masterEnabled: false)
        let health = makeHealthyStatus()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")

        let eval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: health,
            guardianStatus: GuardianStatus(state: .paused)
        )

        #expect(eval.state == .paused)
        #expect(eval.statusLight == .yellow)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings) == .outsideFence)
    }

    @Test("Manual line close produces purple light and fencedBlocked badge")
    func manualLineClosed() {
        let settings = makeSettings(blockAllManaged: true)
        let health = makeHealthyStatus()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")

        let eval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: health,
            guardianStatus: GuardianStatus(state: .yieldedToVPN)
        )

        #expect(eval.state == .lineManuallyClosed)
        #expect(eval.statusLight == .purple)
        #expect(eval.shouldBlockLine)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings) == .fencedBlocked)
    }

    @Test("Non-fatal warnings (IPv6, DNS leak risk, pure WG delay timeout, off-route alert) produce yellow light without blocking line")
    func nonFatalWarningsYellowLight() {
        let settings = makeSettings()

        // Pure proxy leaf delay timeout -> warning only, NOT lineDownBlocked
        let delayTimeoutHealth = makeHealthyStatus(
            outboundSafety: .validProxyLeaf,
            outboundDelayMs: nil,
            outboundDelayError: "request timeout"
        )
        let delayEval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: delayTimeoutHealth,
            guardianStatus: GuardianStatus(state: .yieldedToVPN)
        )
        #expect(delayEval.state == .normal)
        #expect(delayEval.statusLight == .yellow)
        #expect(!delayEval.shouldBlockLine)

        // IPv6 enabled + DNS respect-rules off
        let leakRiskHealth = makeHealthyStatus(ipv6Enabled: true, dnsRespectRules: false)
        let leakEval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: leakRiskHealth,
            guardianStatus: GuardianStatus(state: .yieldedToVPN)
        )
        #expect(leakEval.state == .normal)
        #expect(leakEval.statusLight == .yellow)
        #expect(leakEval.warnings.count >= 2)

        // Off-route or bypass alert
        let anomalyEval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: makeHealthyStatus(),
            guardianStatus: GuardianStatus(state: .yieldedToVPN),
            hasOffRouteOrBypassAlert: true
        )
        #expect(anomalyEval.state == .normal)
        #expect(anomalyEval.statusLight == .yellow)
    }

    @Test("K5 unsafe outbound (strategy group or non-WG) triggers lineDownBlocked with purple light")
    func unsafeOutboundTriggersLineDownBlocked() {
        let settings = makeSettings()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")

        let unsafeCases: [OutboundSafetyStatus] = [
            .strategyGroup(name: "Auto", type: "URLTest"),
            .strategyGroup(name: "Proxy", type: "Selector"),
            .builtInNonProxy(name: "DIRECT", type: "DIRECT"),
            .builtInNonProxy(name: "REJECT", type: "REJECT"),
            .missing(name: "US-Oregon-WG")
        ]

        for unsafe in unsafeCases {
            let eval = ProtectionEvaluator.evaluate(
                settings: settings,
                health: makeHealthyStatus(outboundSafety: unsafe),
                guardianStatus: GuardianStatus(state: .yieldedToVPN)
            )
            if case .lineDownBlocked(let reason) = eval.state {
                #expect(!reason.isEmpty)
            } else {
                Issue.record("Expected .lineDownBlocked for \(unsafe), got \(eval.state)")
            }
            #expect(eval.statusLight == .purple)
            #expect(eval.shouldBlockLine)
            #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings) == .fencedBlocked)
        }
    }

    @Test("A.4 #5: VPN offline with active Guardian blocking is purple, NOT red")
    func vpnOfflineGuardianBlockingIsPurple() {
        let settings = makeSettings()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let offlineHealth = makeHealthyStatus(coreReachable: false, tunConfigEnabled: false, tunInterfaceActive: false)

        let eval = ProtectionEvaluator.evaluate(
            settings: settings,
            health: offlineHealth,
            guardianStatus: makeBlockingGuardian(),
            consecutiveCoreFailures: 2
        )

        if case .vpnOfflineGuardianBlocking(let summary) = eval.state {
            #expect(summary.contains("VPN 已关"))
        } else {
            Issue.record("Expected .vpnOfflineGuardianBlocking, got \(eval.state)")
        }
        #expect(eval.statusLight == .purple)
        #expect(eval.isGuardianActivelyBlocking)
        #expect(eval.headline.contains("VPN 已关"))
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: eval.state, settings: settings) == .fencedBlocked)
    }

    @Test("A.4 #5: Red light appears ONLY when protection failed AND Guardian is NOT actively blocking")
    func protectionFailedRedOnlyWhenGuardianInactive() {
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let offlineHealth = makeHealthyStatus(coreReachable: false, tunConfigEnabled: false, tunInterfaceActive: false)

        // Case 1: Guardian unauthorized / IPC unreachable (nil)
        let evalNil = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: offlineHealth,
            guardianStatus: nil,
            consecutiveCoreFailures: 2
        )
        if case .protectionFailed(let reasons) = evalNil.state {
            #expect(!reasons.isEmpty)
        } else {
            Issue.record("Expected .protectionFailed when guardian is nil")
        }
        #expect(evalNil.statusLight == .red)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: evalNil.state, settings: makeSettings()) == .lineAnomaly)

        // Case 2: onCoreDown == .disconnectOnly
        let evalDisconnectOnly = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .disconnectOnly),
            health: offlineHealth,
            guardianStatus: makeBlockingGuardian(),
            consecutiveCoreFailures: 2
        )
        if case .protectionFailed = evalDisconnectOnly.state {
            #expect(evalDisconnectOnly.statusLight == .red)
        } else {
            Issue.record("Expected .protectionFailed for disconnectOnly")
        }

        // Case 3: Guardian reports blocking state but Fail-Safe removed routes / TUN inactive
        let evalFailSafe = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: offlineHealth,
            guardianStatus: makeBlockingGuardian(tunActive: false, routesInstalled: false, lastError: "TUN 启动失败"),
            consecutiveCoreFailures: 2
        )
        if case .protectionFailed = evalFailSafe.state {
            #expect(evalFailSafe.statusLight == .red)
            #expect(!evalFailSafe.isGuardianActivelyBlocking)
        } else {
            Issue.record("Expected .protectionFailed when Guardian TUN/routes are not active")
        }
    }

    @Test("R6: Distinguishes 'VPN 已开 · 规则未生效' from 'VPN 已关 · 围栏封闭中'")
    func distinguishesVpnActiveRulesInvalidFromVpnOffline() {
        let settings = makeSettings()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")

        // VPN active, mode switched to Direct -> rules invalid, Guardian blocking -> purple
        let directModeHealth = makeHealthyStatus(mode: "direct", rulesValid: true)
        let directWithGuardian = ProtectionEvaluator.evaluate(
            settings: settings,
            health: directModeHealth,
            guardianStatus: makeBlockingGuardian()
        )
        if case .vpnActiveRulesInvalid(let reasons, let blocking) = directWithGuardian.state {
            #expect(blocking == true)
            #expect(reasons.contains { $0.contains("Rule") })
        } else {
            Issue.record("Expected .vpnActiveRulesInvalid(guardianBlocking: true), got \(directWithGuardian.state)")
        }
        #expect(directWithGuardian.statusLight == .purple)
        #expect(directWithGuardian.headline.contains("VPN 已开 · 规则未生效"))
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: directWithGuardian.state, settings: settings) == .fencedBlocked)

        // VPN active, rules missing, Guardian NOT active -> red
        let missingRulesHealth = makeHealthyStatus(
            mode: "rule",
            rulesValid: false,
            ruleValidationIssues: ["缺少置顶阻断规则：RULE-SET,managed-apps-block,REJECT"]
        )
        let missingRulesNoGuardian = ProtectionEvaluator.evaluate(
            settings: settings,
            health: missingRulesHealth,
            guardianStatus: nil
        )
        if case .vpnActiveRulesInvalid(let reasons, let blocking) = missingRulesNoGuardian.state {
            #expect(blocking == false)
            #expect(reasons.contains { $0.contains("managed-apps-block") })
        } else {
            Issue.record("Expected .vpnActiveRulesInvalid(guardianBlocking: false), got \(missingRulesNoGuardian.state)")
        }
        #expect(missingRulesNoGuardian.statusLight == .red)
        #expect(missingRulesNoGuardian.headline.contains("VPN 已开 · 规则未生效"))
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: missingRulesNoGuardian.state, settings: settings) == .lineAnomaly)
    }

    @Test("Core reachability requires 2 consecutive failures before declaring core_down")
    func consecutiveCoreFailureThreshold() {
        let settings = makeSettings()
        let transientHealth = makeHealthyStatus(coreReachable: false, tunInterfaceActive: true)

        // 1st failure: NOT core_down yet
        let firstFailure = ProtectionEvaluator.evaluate(
            settings: settings,
            health: transientHealth,
            guardianStatus: nil,
            consecutiveCoreFailures: 1
        )
        #expect(!firstFailure.isCoreConsideredDown)
        #expect(firstFailure.state == .normal)
        #expect(firstFailure.statusLight == .yellow)

        // 2nd consecutive failure: NOW declared core_down
        let secondFailure = ProtectionEvaluator.evaluate(
            settings: settings,
            health: transientHealth,
            guardianStatus: nil,
            consecutiveCoreFailures: 2
        )
        #expect(secondFailure.isCoreConsideredDown)
        if case .protectionFailed = secondFailure.state {
            #expect(secondFailure.statusLight == .red)
        } else {
            Issue.record("Expected .protectionFailed on 2nd consecutive failure, got \(secondFailure.state)")
        }
    }

    @Test("App badges use fence terminology with zero legacy frozen badge")
    func appBadgeMappingAndNoFrozenBadge() {
        let settings = makeSettings()
        let enabledApp = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app", enabled: true)
        let disabledApp = ManagedApp(name: "Safari", bundleID: "com.apple.Safari", bundlePath: "/Applications/Safari.app", enabled: false)

        #expect(ProtectionEvaluator.appBadge(for: enabledApp, protectionState: .normal, settings: settings) == .routed)
        #expect(ProtectionEvaluator.appBadge(for: enabledApp, protectionState: .normal, settings: settings).rawValue == "专线通行")
        #expect(ProtectionEvaluator.appBadge(for: enabledApp, protectionState: .lineManuallyClosed, settings: settings).rawValue == "围栏封闭")
        #expect(ProtectionEvaluator.appBadge(for: disabledApp, protectionState: .lineManuallyClosed, settings: settings) == .outsideFence)
        #expect(ProtectionEvaluator.appBadge(for: disabledApp, protectionState: .normal, settings: settings).rawValue == "已移出围栏")
        #expect(ProtectionEvaluator.appBadge(for: enabledApp, protectionState: .normal, settings: settings, hasAppAnomaly: true).rawValue == "线路异常")
    }

    @Test("W8A: Current client with tun.enable=false evaluates as VPN offline (purple/red, NEVER green) even when another client's utun exists")
    func currentClientTunDisabledWithForeignUtunIsOfflineNeverGreen() {
        let settings = makeSettings()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let foreignUtunHealth = makeHealthyStatus(
            coreReachable: true,
            tunConfigEnabled: false,
            tunInterfaceActive: true,
            mode: "rule",
            rulesValid: true,
            outboundSafety: .validProxyLeaf
        )

        #expect(foreignUtunHealth.isEffectiveTUNActive == false)
        #expect(foreignUtunHealth.isVPNActive == false)
        #expect(foreignUtunHealth.isFullyProtected == false)

        // Guardian actively blocking -> purple (VPN offline), never green
        let withGuardian = ProtectionEvaluator.evaluate(
            settings: settings,
            health: foreignUtunHealth,
            guardianStatus: makeBlockingGuardian()
        )
        if case .vpnOfflineGuardianBlocking(let summary) = withGuardian.state {
            #expect(summary.contains("tun.enable=false"))
        } else {
            Issue.record("Expected .vpnOfflineGuardianBlocking when tunConfigEnabled=false, got \(withGuardian.state)")
        }
        #expect(withGuardian.statusLight == .purple)
        #expect(withGuardian.statusLight != .green)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: withGuardian.state, settings: settings) == .fencedBlocked)

        // Guardian inactive -> red (protectionFailed), never green
        let withoutGuardian = ProtectionEvaluator.evaluate(
            settings: settings,
            health: foreignUtunHealth,
            guardianStatus: nil
        )
        if case .protectionFailed(let reasons) = withoutGuardian.state {
            #expect(reasons.contains { $0.contains("tun.enable=false") })
        } else {
            Issue.record("Expected .protectionFailed when tunConfigEnabled=false and guardian is inactive, got \(withoutGuardian.state)")
        }
        #expect(withoutGuardian.statusLight == .red)
        #expect(withoutGuardian.statusLight != .green)
        #expect(ProtectionEvaluator.appBadge(for: app, protectionState: withoutGuardian.state, settings: settings) == .lineAnomaly)
    }

    @Test("W8C: guardianNotBlockingReason distinguishes nil IPC, daemon lastError, paused/yielded states, and disconnectOnly")
    func guardianNotBlockingReasonPrecision() {
        let missingRulesHealth = makeHealthyStatus(
            mode: "rule",
            rulesValid: false,
            ruleValidationIssues: ["缺少置顶专线规则：RULE-SET,managed-apps,AWS-Stockholm-Reality"]
        )

        // 1. guardianStatus == nil -> 未授权或 IPC 不可达
        let nilEval = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: missingRulesHealth,
            guardianStatus: nil
        )
        if case .vpnActiveRulesInvalid(let reasons, let blocking) = nilEval.state {
            #expect(!blocking)
            #expect(reasons.contains { $0.contains("内置断网守护未授权或 IPC 不可达") })
            #expect(nilEval.detail.contains("未授权或 IPC 不可达"))
        } else {
            Issue.record("Expected .vpnActiveRulesInvalid when guardianStatus is nil, got \(nilEval.state)")
        }

        // 2. guardianStatus with state: .paused & lastError -> surfaces exact lastError in detail / reasons
        let daemonError = "Failed to install override routes"
        let errorEval = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: missingRulesHealth,
            guardianStatus: GuardianStatus(state: .paused, lastError: daemonError)
        )
        if case .vpnActiveRulesInvalid(let reasons, let blocking) = errorEval.state {
            #expect(!blocking)
            #expect(reasons.contains { $0.contains(daemonError) })
            #expect(errorEval.detail.contains(daemonError))
        } else {
            Issue.record("Expected .vpnActiveRulesInvalid when guardian has lastError, got \(errorEval.state)")
        }

        // 3. onCoreDown == .disconnectOnly -> mentions 仅断开连接
        let disconnectEval = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .disconnectOnly),
            health: missingRulesHealth,
            guardianStatus: makeBlockingGuardian()
        )
        if case .vpnActiveRulesInvalid(let reasons, let blocking) = disconnectEval.state {
            #expect(!blocking)
            #expect(reasons.contains { $0.contains("仅断开连接") })
            #expect(disconnectEval.detail.contains("仅断开连接"))
        } else {
            Issue.record("Expected .vpnActiveRulesInvalid for disconnectOnly, got \(disconnectEval.state)")
        }

        // 4. paused / yieldedToVPN without error -> precise state descriptions
        let pausedEval = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: missingRulesHealth,
            guardianStatus: GuardianStatus(state: .paused)
        )
        #expect(pausedEval.detail.contains("内置断网守护处于暂停状态"))

        let yieldedEval = ProtectionEvaluator.evaluate(
            settings: makeSettings(onCoreDown: .blockNetwork),
            health: missingRulesHealth,
            guardianStatus: GuardianStatus(state: .yieldedToVPN)
        )
        #expect(yieldedEval.detail.contains("内置断网守护尚未切入阻断状态"))
    }
}
