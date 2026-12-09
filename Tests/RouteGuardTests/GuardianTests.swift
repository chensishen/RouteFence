import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Guardian Decision Engine, Config Generator & Route Table Tests")
struct GuardianTests {
    // MARK: - Helpers

    private func makeApp(
        id: String = "chrome",
        name: String = "Google Chrome",
        bundlePath: String = "/Applications/Google Chrome.app",
        extraPaths: [String] = [],
        enabled: Bool = true
    ) -> GuardianAppEntry {
        GuardianAppEntry(
            id: id,
            name: name,
            bundlePath: bundlePath,
            extraPaths: extraPaths,
            enabled: enabled
        )
    }

    // MARK: - 1. GuardianDecisionEngine State Transitions

    @Test("DecisionEngine returns paused when masterEnabled is false")
    func decisionPausedWhenMasterDisabled() {
        let config = GuardianConfig(
            masterEnabled: false,
            apps: [makeApp()],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: false
        )
        #expect(GuardianDecisionEngine.decideState(config: config, liveTUNActive: false) == .paused)
        #expect(GuardianDecisionEngine.decideState(config: config, liveTUNActive: true) == .paused)
    }

    @Test("DecisionEngine returns paused when enabledApps is empty")
    func decisionPausedWhenNoEnabledApps() {
        let emptyConfig = GuardianConfig(
            masterEnabled: true,
            apps: [],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: false
        )
        let disabledOnlyConfig = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp(enabled: false)],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: false
        )
        #expect(GuardianDecisionEngine.decideState(config: emptyConfig) == .paused)
        #expect(GuardianDecisionEngine.decideState(config: disabledOnlyConfig) == .paused)
    }

    @Test("DecisionEngine yields to VPN only when master, apps, VPN, live TUN and rules are all healthy")
    func decisionYieldedToVPNWhenHealthy() {
        let config = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true
        )
        #expect(GuardianDecisionEngine.decideState(config: config, liveTUNActive: nil) == .yieldedToVPN)
        #expect(GuardianDecisionEngine.decideState(config: config, liveTUNActive: true) == .yieldedToVPN)
    }

    @Test("DecisionEngine enters blocking when VPN offline, rules invalid, or live TUN drops")
    func decisionBlockingWhenUnhealthy() {
        let vpnDown = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: true
        )
        let rulesInvalid = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: false
        )
        let configHealthy = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true
        )

        #expect(GuardianDecisionEngine.decideState(config: vpnDown) == .blocking)
        #expect(GuardianDecisionEngine.decideState(config: rulesInvalid) == .blocking)
        // Fast-path PF_ROUTE: even before app syncs vpnHealthy=false, missing live TUN triggers blocking immediately
        #expect(GuardianDecisionEngine.decideState(config: configHealthy, liveTUNActive: false) == .blocking)
    }

    @Test("Transition barrier forces blocking even when VPN, rules, and live TUN are healthy, but respects paused gates")
    func decisionTransitionBlockingBarrier() {
        let barrierActive = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true,
            transitionBlocking: true
        )
        #expect(GuardianDecisionEngine.decideState(config: barrierActive, liveTUNActive: true) == .blocking)
        #expect(GuardianDecisionEngine.decideState(config: barrierActive, liveTUNActive: nil) == .blocking)

        let eval = GuardianDecisionEngine.evaluate(
            previousState: .yieldedToVPN,
            previousConfig: GuardianConfig(
                masterEnabled: true,
                apps: [makeApp()],
                vpnHealthy: true,
                expectedRuleProvidersHealthy: true,
                transitionBlocking: false
            ),
            nextConfig: barrierActive,
            liveTUNActive: true
        )
        #expect(eval.targetState == .blocking)
        #expect(eval.shouldFlushDNS == true)

        // masterEnabled == false overrides transitionBlocking -> paused
        let masterDisabled = GuardianConfig(
            masterEnabled: false,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true,
            transitionBlocking: true
        )
        #expect(GuardianDecisionEngine.decideState(config: masterDisabled, liveTUNActive: true) == .paused)

        // No enabled apps overrides transitionBlocking -> paused
        let noEnabledApps = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp(enabled: false)],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true,
            transitionBlocking: true
        )
        #expect(GuardianDecisionEngine.decideState(config: noEnabledApps, liveTUNActive: true) == .paused)
    }

    @Test("shouldFlushDNS triggers when transitionBlocking flips from true to false")
    func dnsFlushOnTransitionBlockingRelease() {
        let barrierOn = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: false,
            transitionBlocking: true
        )
        let barrierOffStillBlocking = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: false,
            expectedRuleProvidersHealthy: false,
            transitionBlocking: false
        )
        let barrierOffHealthy = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true,
            transitionBlocking: false
        )

        // Even if state stays .blocking (switch ended while VPN still unhealthy), releasing barrier flushes DNS
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .blocking,
            nextState: .blocking,
            previousConfig: barrierOn,
            nextConfig: barrierOffStillBlocking
        ) == true)

        // Steady-state transitionBlocking == true does not spuriously flush DNS
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .blocking,
            nextState: .blocking,
            previousConfig: barrierOn,
            nextConfig: barrierOn
        ) == false)

        // Releasing barrier into healthy VPN yields to VPN and flushes DNS
        let decision = GuardianDecisionEngine.evaluate(
            previousState: .blocking,
            previousConfig: barrierOn,
            nextConfig: barrierOffHealthy,
            liveTUNActive: true
        )
        #expect(decision.targetState == .yieldedToVPN)
        #expect(decision.shouldFlushDNS == true)
    }

    // MARK: - 2. GuardianDecisionEngine DNS Flush Triggers

    @Test("shouldFlushDNS triggers on entering or leaving blocking state")
    func dnsFlushOnBlockingTransitions() {
        let cfg = GuardianConfig(masterEnabled: true, apps: [makeApp()], vpnHealthy: true, expectedRuleProvidersHealthy: true)

        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .yieldedToVPN, nextState: .blocking, previousConfig: cfg, nextConfig: cfg
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .paused, nextState: .blocking, previousConfig: cfg, nextConfig: cfg
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .blocking, nextState: .yieldedToVPN, previousConfig: cfg, nextConfig: cfg
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .blocking, nextState: .paused, previousConfig: cfg, nextConfig: cfg
        ) == true)
    }

    @Test("shouldFlushDNS triggers when masterEnabled turns off")
    func dnsFlushOnMasterDisable() {
        let prev = GuardianConfig(masterEnabled: true, apps: [makeApp()], vpnHealthy: true, expectedRuleProvidersHealthy: true)
        let next = GuardianConfig(masterEnabled: false, apps: [makeApp()], vpnHealthy: true, expectedRuleProvidersHealthy: true)

        let decision = GuardianDecisionEngine.evaluate(
            previousState: .yieldedToVPN,
            previousConfig: prev,
            nextConfig: next,
            liveTUNActive: true
        )
        #expect(decision.targetState == .paused)
        #expect(decision.shouldFlushDNS == true)
    }

    @Test("shouldFlushDNS triggers when a previously enabled app is disabled or removed (R3)")
    func dnsFlushOnSingleAppDisabledOrRemoved() {
        let appA = makeApp(id: "a", name: "Chrome", bundlePath: "/Applications/Google Chrome.app", enabled: true)
        let appB = makeApp(id: "b", name: "Telegram", bundlePath: "/Applications/Telegram.app", enabled: true)
        let appBDisabled = makeApp(id: "b", name: "Telegram", bundlePath: "/Applications/Telegram.app", enabled: false)

        let prev = GuardianConfig(masterEnabled: true, apps: [appA, appB], vpnHealthy: true, expectedRuleProvidersHealthy: true)
        let disabledNext = GuardianConfig(masterEnabled: true, apps: [appA, appBDisabled], vpnHealthy: true, expectedRuleProvidersHealthy: true)
        let removedNext = GuardianConfig(masterEnabled: true, apps: [appA], vpnHealthy: true, expectedRuleProvidersHealthy: true)

        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .yieldedToVPN, nextState: .yieldedToVPN, previousConfig: prev, nextConfig: disabledNext
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .blocking, nextState: .blocking, previousConfig: prev, nextConfig: disabledNext
        ) == true)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .yieldedToVPN, nextState: .yieldedToVPN, previousConfig: prev, nextConfig: removedNext
        ) == true)
    }

    @Test("shouldFlushDNS triggers on flushDNSNonce increment and stays false on steady state")
    func dnsFlushOnNonceIncrementAndSteadyState() {
        let prev = GuardianConfig(
            masterEnabled: true,
            apps: [makeApp()],
            vpnHealthy: true,
            expectedRuleProvidersHealthy: true,
            flushDNSNonce: 2
        )
        let same = prev
        var bumped = prev
        bumped.flushDNSNonce = 3

        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .yieldedToVPN, nextState: .yieldedToVPN, previousConfig: prev, nextConfig: same
        ) == false)
        #expect(GuardianDecisionEngine.shouldFlushDNS(
            previousState: .yieldedToVPN, nextState: .yieldedToVPN, previousConfig: prev, nextConfig: bumped
        ) == true)
    }

    // MARK: - 3. GuardianConfig Sanitization

    @Test("GuardianConfig.sanitized rejects newlines, NUL bytes, relative paths, and system/Clash protected paths")
    func configSanitization() {
        let raw = GuardianConfig(
            masterEnabled: true,
            allowLAN: true,
            apps: [
                makeApp(
                    id: "valid\n",
                    name: "Valid App\r\n",
                    bundlePath: "/Applications/Telegram.app",
                    extraPaths: [
                        "/usr/local/bin/tg-helper",
                        "/usr/local/bin",
                        "/usr/bin/curl",
                        "relative/helper",
                        "/opt/tg\0evil",
                        "/opt/tg\ninjected",
                        "/opt/homebrew/bin/custom-cli"
                    ],
                    enabled: true
                ),
                makeApp(id: "newline", name: "Bad", bundlePath: "/Applications/Bad\n.app"),
                makeApp(id: "nul", name: "Nul", bundlePath: "/Applications/Nul\0.app"),
                makeApp(id: "rel", name: "Rel", bundlePath: "Applications/Rel.app"),
                makeApp(id: "sys", name: "Sys", bundlePath: "/System/Applications/Safari.app"),
                makeApp(id: "usr", name: "Usr", bundlePath: "/usr/bin/ssh"),
                makeApp(id: "flclash", name: "FlClash", bundlePath: "/Applications/FlClash.app"),
                makeApp(id: "verge", name: "Clash Verge", bundlePath: "/Applications/Clash Verge.app"),
                makeApp(id: "self", name: "RouteGuard", bundlePath: "/Applications/RouteGuard.app"),
                makeApp(id: "selfFence", name: "RouteFence", bundlePath: "/Applications/RouteFence.app")
            ],
            vpnHealthy: false,
            clashAPIURL: "http://192.168.1.50:9090",
            expectedRuleProvidersHealthy: false,
            flushDNSNonce: -5
        )

        let clean = raw.sanitized()
        #expect(clean.apps.count == 1)
        #expect(clean.apps[0].id == "valid")
        #expect(clean.apps[0].name == "Valid App")
        #expect(clean.apps[0].bundlePath == "/Applications/Telegram.app")
        // /usr/local/bin/tg-helper and /opt/homebrew/bin/custom-cli survive, while /usr/local/bin container and /usr/bin/curl are filtered out
        #expect(clean.apps[0].extraPaths == ["/opt/homebrew/bin/custom-cli", "/usr/local/bin/tg-helper"])
        // Non-loopback clashAPIURL rejected
        #expect(clean.clashAPIURL.isEmpty)
        #expect(clean.flushDNSNonce == 0)
        #expect(clean.transitionBlocking == false)
    }

    @Test("GuardianConfig decodes legacy JSON without transitionBlocking and preserves transitionBlocking through sanitized()")
    func configTransitionBlockingCodableAndSanitized() throws {
        // Legacy IPC frame omitting transitionBlocking
        let legacyJSON = """
        {
            "masterEnabled": true,
            "allowLAN": false,
            "apps": [
                {
                    "id": "chrome",
                    "name": "Google Chrome",
                    "bundlePath": "/Applications/Google Chrome.app",
                    "extraPaths": [],
                    "enabled": true
                }
            ],
            "vpnHealthy": true,
            "clashAPIURL": "http://127.0.0.1:9090",
            "expectedRuleProvidersHealthy": true,
            "flushDNSNonce": 4
        }
        """
        let decodedLegacy = try JSONDecoder().decode(GuardianConfig.self, from: Data(legacyJSON.utf8))
        #expect(decodedLegacy.transitionBlocking == false)
        #expect(decodedLegacy.masterEnabled == true)
        #expect(decodedLegacy.flushDNSNonce == 4)

        // Round-trip with transitionBlocking == true and preservation across sanitized()
        let activeBarrier = GuardianConfig(
            masterEnabled: true,
            allowLAN: true,
            apps: [makeApp()],
            vpnHealthy: true,
            clashAPIURL: "http://127.0.0.1:9090",
            expectedRuleProvidersHealthy: true,
            flushDNSNonce: 7,
            transitionBlocking: true
        )
        let encoded = try JSONEncoder().encode(activeBarrier)
        let decodedModern = try JSONDecoder().decode(GuardianConfig.self, from: encoded)
        #expect(decodedModern.transitionBlocking == true)
        #expect(decodedModern.sanitized().transitionBlocking == true)
    }

    // MARK: - 4. GuardianConfigGenerator

    @Test("generateRandomSecret produces 32-char hex tokens")
    func randomSecretFormat() {
        let s1 = GuardianConfigGenerator.generateRandomSecret()
        let s2 = GuardianConfigGenerator.generateRandomSecret()
        #expect(s1.count == 32)
        #expect(s2.count == 32)
        #expect(s1 != s2)
        let hexChars = CharacterSet(charactersIn: "0123456789abcdef")
        #expect(s1.unicodeScalars.allSatisfy { hexChars.contains($0) })
    }

    @Test("generateManagedAppsRulesYAML emits dual PROCESS-PATH-REGEX and PROCESS-NAME-REGEX rules")
    func managedAppsRulesDualEmission() {
        let config = GuardianConfig(
            masterEnabled: true,
            apps: [
                makeApp(
                    id: "chrome",
                    name: "Google Chrome",
                    bundlePath: "/Applications/Google Chrome.app",
                    extraPaths: ["/opt/tools/chrome+helper (1)"],
                    enabled: true
                ),
                makeApp(
                    id: "disabled",
                    name: "DisabledApp",
                    bundlePath: "/Applications/Disabled.app",
                    enabled: false
                )
            ]
        )

        let yaml = GuardianConfigGenerator.generateManagedAppsRulesYAML(config: config)
        #expect(yaml.contains("payload:"))
        #expect(yaml.contains("PROCESS-PATH-REGEX,^/Applications/Google Chrome\\.app(/|$)"))
        #expect(yaml.contains("PROCESS-PATH-REGEX,^/opt/tools/chrome\\+helper \\(1\\)(/|$)"))
        #expect(yaml.contains("PROCESS-NAME-REGEX,^Google Chrome( |$)"))
        #expect(!yaml.contains("Disabled"))
    }

    @Test("generateActiveMihomoConfig matches Section 6.5 settings and strict rule order")
    func activeMihomoConfigStructureAndOrder() {
        let secret = "0123456789abcdef0123456789abcdef"
        let rulesPath = "/var/run/routeguard-guardian/guard-managed-apps.yaml"

        let configNoLAN = GuardianConfig(masterEnabled: true, allowLAN: false, apps: [makeApp()])
        let yamlNoLAN = GuardianConfigGenerator.generateActiveMihomoConfig(
            config: configNoLAN,
            rulesFilePath: rulesPath,
            secret: secret
        )

        #expect(yamlNoLAN.contains("external-controller: 127.0.0.1:19099"))
        #expect(yamlNoLAN.contains("secret: '\(secret)'"))
        #expect(yamlNoLAN.contains("mode: rule"))
        #expect(yamlNoLAN.contains("find-process-mode: always"))
        #expect(yamlNoLAN.contains("ipv6: true"))
        #expect(yamlNoLAN.contains("enable: false"))
        #expect(yamlNoLAN.contains("fake-ip-range: \"198.20.0.1/16\""))
        #expect(yamlNoLAN.contains("stack: gvisor"))
        #expect(yamlNoLAN.contains("auto-route: false"))
        #expect(yamlNoLAN.contains("dns-mode: disabled"))
        #expect(yamlNoLAN.contains("dns-hijack: []"))
        #expect(yamlNoLAN.contains("inet4-address: [\"198.20.0.1/30\"]"))
        #expect(yamlNoLAN.contains("inet6-address: [\"fdfe:dcba:9877::1/126\"]"))
        #expect(yamlNoLAN.contains("type: inline"))
        #expect(yamlNoLAN.contains("behavior: classical"))
        #expect(yamlNoLAN.contains("payload:\n"))
        #expect(yamlNoLAN.contains("PROCESS-PATH-REGEX,^/Applications/Google Chrome\\.app(/|$)"))
        #expect(yamlNoLAN.contains("PROCESS-NAME-REGEX,^Google Chrome( |$)"))
        #expect(!yamlNoLAN.contains("type: file"))
        #expect(!yamlNoLAN.contains("path: '\(rulesPath)'"))
        #expect(!yamlNoLAN.contains("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"))
        #expect(!yamlNoLAN.contains("IP-CIDR6,fc00::/7,DIRECT,no-resolve"))

        // Empty enabled apps emits inline payload: []
        let configEmpty = GuardianConfig(masterEnabled: true, allowLAN: false, apps: [])
        let yamlEmpty = GuardianConfigGenerator.generateActiveMihomoConfig(
            config: configEmpty,
            rulesFilePath: rulesPath,
            secret: secret
        )
        #expect(yamlEmpty.contains("type: inline"))
        #expect(yamlEmpty.contains("payload: []"))

        // Clash Verge Service Mode paths must be present in allowedClashPathPrefixes
        #expect(GuardianRouteTable.allowedClashPathPrefixes.contains("/Library/Application Support/clash-verge-service"))
        #expect(GuardianRouteTable.allowedClashPathPrefixes.contains("/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle"))

        // With allowLAN = true, verify strict rule ordering:
        // 1. Clash allow -> 2. LAN bypass -> 3. RULE-SET,managed-apps,REJECT -> 4. 198.18.0.0/15 REJECT -> 5. MATCH,DIRECT
        let configWithLAN = GuardianConfig(masterEnabled: true, allowLAN: true, apps: [makeApp()])
        let yamlWithLAN = GuardianConfigGenerator.generateActiveMihomoConfig(
            config: configWithLAN,
            rulesFilePath: rulesPath,
            secret: secret
        )

        let lines = yamlWithLAN.components(separatedBy: "\n")
        let rulesStart = lines.firstIndex(of: "rules:")
        #expect(rulesStart != nil)
        let ruleLines = Array(lines[(rulesStart! + 1)...]).filter { $0.trimmingCharacters(in: .whitespaces).hasPrefix("- ") }

        let idxFlClashPath = ruleLines.firstIndex { $0.contains("PROCESS-PATH-REGEX") && $0.contains("FlClash") && $0.contains(",DIRECT") }
        let idxVergeServiceSupport = ruleLines.firstIndex { $0.contains("PROCESS-PATH-REGEX") && $0.contains("/Library/Application Support/clash-verge-service") && $0.contains(",DIRECT") }
        let idxVergeServiceBundle = ruleLines.firstIndex { $0.contains("PROCESS-PATH-REGEX") && $0.contains("/Library/PrivilegedHelperTools/io\\.github\\.clash-verge-rev\\.clash-verge-rev\\.service\\.bundle") && $0.contains(",DIRECT") }
        let idxVergeName = ruleLines.firstIndex { $0.contains("PROCESS-NAME,verge-mihomo,DIRECT") }
        let idxLANv4 = ruleLines.firstIndex { $0.contains("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve") }
        let idxLANv6 = ruleLines.firstIndex { $0.contains("IP-CIDR6,fe80::/10,DIRECT,no-resolve") }
        let idxManagedReject = ruleLines.firstIndex { $0.contains("RULE-SET,managed-apps,REJECT") }
        let idxFakeIPReject = ruleLines.firstIndex { $0.contains("IP-CIDR,198.18.0.0/15,REJECT,no-resolve") }
        let idxMatchDirect = ruleLines.firstIndex { $0.contains("MATCH,DIRECT") }

        #expect(idxFlClashPath != nil)
        #expect(idxVergeServiceSupport != nil)
        #expect(idxVergeServiceBundle != nil)
        #expect(idxVergeName != nil)
        #expect(idxLANv4 != nil)
        #expect(idxLANv6 != nil)
        #expect(idxManagedReject != nil)
        #expect(idxFakeIPReject != nil)
        #expect(idxMatchDirect != nil)

        #expect(idxFlClashPath! < idxLANv4!)
        #expect(idxVergeServiceSupport! < idxManagedReject!)
        #expect(idxVergeServiceBundle! < idxManagedReject!)
        #expect(idxVergeName! < idxLANv4!)
        #expect(idxLANv4! < idxLANv6!)
        #expect(idxLANv6! < idxManagedReject!)
        #expect(idxManagedReject! < idxFakeIPReject!)
        #expect(idxFakeIPReject! < idxMatchDirect!)
        #expect(idxMatchDirect! == ruleLines.count - 1)
    }

    @Test("generateIdleMihomoConfig disables TUN and DNS with zero interference")
    func idleMihomoConfig() {
        let secret = "abcdef0123456789abcdef0123456789"
        let yaml = GuardianConfigGenerator.generateIdleMihomoConfig(secret: secret)
        #expect(yaml.contains("external-controller: 127.0.0.1:19099"))
        #expect(yaml.contains("secret: '\(secret)'"))
        // Both dns and tun sections disable their subsystems
        let tunRange = yaml.range(of: "tun:")
        let dnsRange = yaml.range(of: "dns:")
        #expect(tunRange != nil)
        #expect(dnsRange != nil)
        #expect(!yaml.contains("enable: true"))
        #expect(yaml.contains("MATCH,DIRECT"))
    }

    // MARK: - 5. GuardianRouteTable Invariants

    @Test("GuardianRouteTable never includes forbidden CIDRs and strictly beats Clash auto-route prefixes")
    func routeTableInvariants() {
        let forbidden: Set<String> = [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "0.0.0.0/8",
            "127.0.0.0/8",
            "224.0.0.0/4"
        ]

        // Clash/Mihomo auto-route default IPv4 CIDRs and their prefix lengths
        let clashAutoRoutes: [(start: UInt32, end: UInt32, prefix: Int)] = [
            (ipv4ToUInt32("1.0.0.0"), ipv4ToUInt32("1.255.255.255"), 8),
            (ipv4ToUInt32("2.0.0.0"), ipv4ToUInt32("3.255.255.255"), 7),
            (ipv4ToUInt32("4.0.0.0"), ipv4ToUInt32("7.255.255.255"), 6),
            (ipv4ToUInt32("8.0.0.0"), ipv4ToUInt32("15.255.255.255"), 5),
            (ipv4ToUInt32("16.0.0.0"), ipv4ToUInt32("31.255.255.255"), 4),
            (ipv4ToUInt32("32.0.0.0"), ipv4ToUInt32("63.255.255.255"), 3),
            (ipv4ToUInt32("64.0.0.0"), ipv4ToUInt32("127.255.255.255"), 2),
            (ipv4ToUInt32("128.0.0.0"), ipv4ToUInt32("255.255.255.255"), 1)
        ]

        #expect(!GuardianRouteTable.ipv4OverrideCIDRs.isEmpty)

        for cidr in GuardianRouteTable.ipv4OverrideCIDRs {
            #expect(!forbidden.contains(cidr))
            let parts = cidr.split(separator: "/")
            #expect(parts.count == 2)
            let ipVal = ipv4ToUInt32(String(parts[0]))
            let prefix = Int(parts[1])!

            // Must NOT overlap 0.0.0.0/8 (DHCP) or 224.0.0.0/4 (multicast)
            let firstOctet = (ipVal >> 24) & 0xFF
            #expect(firstOctet != 0)
            #expect(firstOctet < 224)

            // Must have prefix strictly deeper (> clash.prefix) than the enclosing Clash auto-route block
            let enclosing = clashAutoRoutes.first { ipVal >= $0.start && ipVal <= $0.end }
            #expect(enclosing != nil)
            #expect(prefix > enclosing!.prefix)
        }

        // IPv6 CIDRs must be strictly /2 (strictly +1 bit deeper than Clash ::/1 and 8000::/1)
        #expect(GuardianRouteTable.ipv6OverrideCIDRs == ["::/2", "4000::/2", "8000::/2", "c000::/2"])
        for v6 in GuardianRouteTable.ipv6OverrideCIDRs {
            #expect(v6.hasSuffix("/2"))
        }
    }

    @Test("GuardianRouteTable.ipv4OverrideCIDRs exhaustively covers all public IPv4 ranges including Chrome bypass IPs and excludes 0/8, 127/8, 224/4")
    func routeTableExhaustiveIPv4Coverage() {
        struct IPv4CIDRRange {
            let cidr: String
            let start: UInt32
            let end: UInt32
            let prefix: Int
        }

        let ranges: [IPv4CIDRRange] = GuardianRouteTable.ipv4OverrideCIDRs.map { cidr in
            let parts = cidr.split(separator: "/")
            let ipVal = ipv4ToUInt32(String(parts[0]))
            let prefix = Int(parts[1])!
            let mask: UInt32 = prefix == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - prefix))
            let start = ipVal & mask
            let end = start | ~mask
            return IPv4CIDRRange(cidr: cidr, start: start, end: end, prefix: prefix)
        }

        func matchingCIDRs(for ip: UInt32) -> [IPv4CIDRRange] {
            ranges.filter { ip >= $0.start && ip <= $0.end }
        }

        // 1. Live Chrome bypass IPs from routeguard.sqlite must be strictly covered
        let chromeBypassIPs = ["142.250.157.188", "74.125.203.188", "1.1.1.1", "8.8.8.8", "9.9.9.9", "11.0.0.1", "126.255.255.254", "223.255.255.254"]
        for ipString in chromeBypassIPs {
            let matches = matchingCIDRs(for: ipv4ToUInt32(ipString))
            #expect(matches.count == 1, "Expected \(ipString) to be covered by exactly 1 override CIDR")
        }

        // 2. Verify no two override CIDRs overlap each other
        for i in 0..<ranges.count {
            for j in (i + 1)..<ranges.count {
                let overlaps = ranges[i].start <= ranges[j].end && ranges[j].start <= ranges[i].end
                #expect(!overlaps, "CIDRs \(ranges[i].cidr) and \(ranges[j].cidr) must not overlap")
            }
        }

        // 3. Exhaustively sweep every first octet 0...255 across sub-octet boundaries (0, 1, 127, 128, 254, 255)
        let sampleSecondOctets: [UInt32] = [0, 1, 16, 31, 127, 128, 168, 254, 255]
        for firstOctet in UInt32(0)...UInt32(255) {
            for secondOctet in sampleSecondOctets {
                let ip = (firstOctet << 24) | (secondOctet << 16) | (1 << 8) | 1
                let matches = matchingCIDRs(for: ip)

                if firstOctet == 0 || firstOctet == 127 || firstOctet >= 224 {
                    // 0.0.0.0/8 (DHCP), 127.0.0.0/8 (Loopback), 224.0.0.0/4 (Multicast), 240.0.0.0/4 (Reserved) MUST be excluded
                    #expect(matches.isEmpty, "Excluded IP \(firstOctet).\(secondOctet).1.1 must NOT match any override CIDR")
                } else if firstOctet == 10 {
                    // 10.0.0.0/8 RFC1918 LAN is intentionally excluded
                    #expect(matches.isEmpty, "10.0.0.0/8 LAN IP must NOT match override CIDR")
                } else {
                    // Every single remaining octet 1..223 (including all public routable IPv4 space) MUST be covered by exactly 1 CIDR
                    #expect(matches.count == 1, "Public IP \(firstOctet).\(secondOctet).1.1 must be covered without gap")
                }
            }
        }
    }

    @Test("GuardianRouteTable covers Chrome client-exit leak IP 142.251.170.188 and excludes hot-standby guardian TUN IPs from Clash TUN inspection")
    func routeTableCoversChromeLeakAndExcludesHotStandbyGuardianTUN() {
        func cidrMatches(_ cidr: String, ip: UInt32) -> Bool {
            let parts = cidr.split(separator: "/")
            guard parts.count == 2, let prefix = Int(parts[1]) else { return false }
            let networkIP = ipv4ToUInt32(String(parts[0]))
            let mask: UInt32 = prefix == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - prefix))
            let start = networkIP & mask
            let end = start | ~mask
            return ip >= start && ip <= end
        }

        // 1. Live Chrome bypass / client-exit leak IPs (including 00:19:11 leak 142.251.170.188)
        let observedChromeLeakIPs = [
            "142.251.170.188",
            "142.250.157.188",
            "74.125.203.188"
        ]
        for ipString in observedChromeLeakIPs {
            let ipVal = ipv4ToUInt32(ipString)
            let matches = GuardianRouteTable.ipv4OverrideCIDRs.filter { cidrMatches($0, ip: ipVal) }
            #expect(matches.count == 1, "Expected \(ipString) to be covered by exactly 1 override CIDR")
        }

        // 2. Hot-standby guardian TUN addresses must be strictly excluded so TUNInterfaceInspector never mistakes guardian utun for Clash TUN
        #expect(GuardianRouteTable.guardianSelfTUNIPs.contains("198.20.0.1"))
        #expect(GuardianRouteTable.guardianSelfTUNIPs.contains("fdfe:dcba:9877::1"))
        #expect(GuardianRouteTable.guardianSelfTUNIPs.contains(GuardianRouteTable.guardianTUNIPv4Address))
        #expect(GuardianRouteTable.guardianSelfTUNIPs.contains(GuardianRouteTable.guardianTUNIPv6Address))

        let inspectedIPs = TUNInterfaceInspector.activeTUNLocalIPs(
            configuredAddresses: [
                GuardianRouteTable.guardianTUNIPv4CIDR,
                GuardianRouteTable.guardianTUNIPv6CIDR,
                "198.18.0.1/30"
            ]
        )
        #expect(!inspectedIPs.contains("198.20.0.1"))
        #expect(!inspectedIPs.contains("fdfe:dcba:9877::1"))
        #expect(inspectedIPs.contains("198.18.0.1"))
    }

    // MARK: - 6. GuardianInstaller Socket Readiness

    @Test("GuardianInstaller.isSocketPresent and waitForSocketReady reflect socket file presence and timeout quickly when absent")
    func guardianInstallerSocketReadiness() async throws {
        let fm = FileManager.default
        let root = URL(fileURLWithPath: "/tmp/rg-socket-ready-test-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: root, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: root) }

        let socketPath = root.appendingPathComponent("routeguard-daemon.sock").path
        let paths = GuardianInstaller.Paths(
            embeddedDirectory: root.appendingPathComponent("embedded").path,
            installedDaemonPath: root.appendingPathComponent("embedded/RouteGuardDaemon").path,
            installedMihomoPath: root.appendingPathComponent("embedded/mihomo").path,
            daemonSocketPath: socketPath,
            guardianRuntimeDirectory: root.appendingPathComponent("run").path,
            legacyLaunchDaemonPlist: root.appendingPathComponent("legacy.plist").path,
            stagingParentDirectory: root.path
        )
        let installer = GuardianInstaller(paths: paths) { _ in }

        // 1. Socket absent -> isSocketPresent() == false, waitForSocketReady returns false quickly on timeout
        #expect(!installer.isSocketPresent())
        let absentStart = Date()
        let absentReady = await installer.waitForSocketReady(timeoutSeconds: 0.12)
        let absentElapsed = Date().timeIntervalSince(absentStart)
        #expect(!absentReady)
        #expect(absentElapsed < 1.0)

        // 2. Socket appears asynchronously -> waitForSocketReady returns true once created
        let creatorTask = Task {
            try? await Task.sleep(nanoseconds: 60_000_000)
            FileManager.default.createFile(atPath: socketPath, contents: Data())
        }
        let delayedReady = await installer.waitForSocketReady(timeoutSeconds: 1.0)
        await creatorTask.value
        #expect(delayedReady)
        #expect(installer.isSocketPresent())

        // 3. Socket already exists -> waitForSocketReady returns true immediately
        let immediateStart = Date()
        let immediateReady = await installer.waitForSocketReady(timeoutSeconds: 2.0)
        let immediateElapsed = Date().timeIntervalSince(immediateStart)
        #expect(immediateReady)
        #expect(immediateElapsed < 0.1)
    }

    private func ipv4ToUInt32(_ ip: String) -> UInt32 {
        let octets = ip.split(separator: ".").compactMap { UInt32($0) }
        precondition(octets.count == 4, "Invalid IPv4: \(ip)")
        return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
    }
}
