import Foundation
import Darwin
import JavaScriptCore
import Testing
@testable import RouteGuardCore

@Suite("Clash Verge Rev Persistence Tests")
struct ClashVergePersistenceTests {
    @Test("Merge.yaml uses 0-space root indentation, inline providers, auto-fills proxy-server-nameserver, and is idempotent")
    func mergeYAMLIdempotentPatch() {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Telegram", bundleID: "ru.keepcoder.Telegram", bundlePath: "/Applications/Telegram.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let originalMerge = """
        mode: global
        ipv6: true
        dns:
          enable: true
          ipv6: true
          respect-rules: false
          proxy-server-nameserver: []
        rule-providers:
          user-custom:
            type: http
            behavior: domain
            url: https://example.com/rules.yaml
        """

        let patched1 = patcher.patchMergeYAML(originalMerge, ruleSets: ruleSets)
        let patched2 = patcher.patchMergeYAML(patched1, ruleSets: ruleSets)

        // 幂等性
        #expect(patched1 == patched2)

        // 0 空格根缩进
        let lines = patched1.components(separatedBy: "\n")
        #expect(lines.contains("mode: rule"))
        #expect(lines.contains("ipv6: false"))
        #expect(lines.contains("find-process-mode: always"))
        #expect(lines.contains("dns:"))
        #expect(lines.contains("rule-providers:"))

        // DNS 强约束 & proxy-server-nameserver 自动补齐
        #expect(patched1.contains("respect-rules: true"))
        #expect(patched1.contains("223.5.5.5"))
        #expect(patched1.contains("1.1.1.1"))
        #expect(!patched1.contains("proxy-server-nameserver: []"))

        // 保留原有 user-custom provider，并写入 inline 双规则集（含 K1 进程名规则）
        #expect(patched1.contains("user-custom:"))
        #expect(patched1.contains("managed-apps:"))
        #expect(patched1.contains("managed-apps-block:"))
        #expect(patched1.contains("type: inline"))
        #expect(patched1.contains("PROCESS-PATH-REGEX,^/Applications/Telegram\\.app(/|$)"))
        #expect(patched1.contains("PROCESS-NAME-REGEX,^Telegram( |$)"))
        #expect(patched1.contains("payload: []"))

        // 若用户已有非空 proxy-server-nameserver，则保留用户配置
        let withUserNS = """
        dns:
          enable: true
          proxy-server-nameserver:
            - 9.9.9.9
        """
        let patchedUserNS = patcher.patchMergeYAML(withUserNS, ruleSets: ruleSets)
        #expect(patchedUserNS.contains("9.9.9.9"))
        #expect(!patchedUserNS.contains("223.5.5.5"))
    }

    @Test("Script.js wraps user main as __rgUserMain once without double-wrapping on re-run")
    func scriptJSWrapsUserMainIdempotently() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let userScript = """
        // User's existing Verge script
        function main(config, profileName) {
          config["mixed-port"] = 7897;
          return config;
        }
        """

        let patched1 = try patcher.patchScriptJS(
            userScript,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false
        )
        let patched2 = try patcher.patchScriptJS(
            patched1,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false
        )

        // 二次执行逐字节幂等
        #expect(patched1 == patched2)

        // 用户 main 被精确包装为 __rgUserMain 一次
        let userMainDeclCount = patched1.components(separatedBy: "function __rgUserMain(").count - 1
        #expect(userMainDeclCount == 1)

        // RouteGuard 注入的 main 仅存在一次且调用 __rgUserMain
        let rgMainDeclCount = patched1.components(separatedBy: "function main(config, profileName)").count - 1
        #expect(rgMainDeclCount == 1)
        #expect(patched1.contains("typeof __rgUserMain === \"function\""))
        #expect(patched1.contains("config[\"mixed-port\"] = 7897;"))
        #expect(patched1.contains("US-Oregon-WG"))
        #expect(patched1.contains("PROCESS-NAME-REGEX,^Google Chrome( |$)"))
    }

    @Test("dns_config.yaml sets respect-rules, disables ipv6, and ensures non-empty proxy-server-nameserver")
    func dnsConfigPatching() {
        let patcher = ClashVergeConfigPatcher()
        let original = """
        enable: true
        enhanced-mode: fake-ip
        ipv6: true
        respect-rules: false
        nameserver:
          - https://doh.pub/dns-query
        """

        let patched1 = patcher.patchDNSConfigYAML(original)
        let patched2 = patcher.patchDNSConfigYAML(patched1)

        #expect(patched1 == patched2)
        #expect(patched1.contains("respect-rules: true"))
        #expect(patched1.contains("ipv6: false"))
        #expect(patched1.contains("proxy-server-nameserver:"))
        #expect(patched1.contains("223.5.5.5"))
        #expect(patched1.contains("enhanced-mode: fake-ip"))
    }

    @Test("clash-verge.yaml aligns tun.enable with running TUN state without clobbering other TUN fields")
    func runtimeConfigTUNAlignment() throws {
        let patcher = ClashVergeConfigPatcher()
        let ruleSets = RuleGenerator.generate(apps: [], masterEnabled: true, blockAllManaged: false)

        let originalRuntime = """
        mode: rule
        tun:
          enable: true
          stack: gvisor
          auto-route: true
        rules:
          - IP-CIDR,198.51.100.7/32,DIRECT
          - MATCH,DIRECT
        """

        let alignedOff = try patcher.patchRuntimeConfigYAML(
            originalRuntime,
            ruleSets: ruleSets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            currentTUNEnabled: false
        )
        #expect(alignedOff.contains("  enable: false"))
        #expect(alignedOff.contains("  stack: gvisor"))
        #expect(alignedOff.contains("  auto-route: true"))

        let alignedOn = try patcher.patchRuntimeConfigYAML(
            alignedOff,
            ruleSets: ruleSets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            currentTUNEnabled: true
        )
        #expect(alignedOn.contains("  enable: true"))
        #expect(alignedOn.contains("  stack: gvisor"))
    }

    @Test("Full applyAndReload preserves single .routeguard.bak, uses force=false reload, and validates rules")
    func fullApplyAndReloadWithBackupInvariant() async throws {
        let vergeDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-verge-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: vergeDir) }

        let profilesDir = vergeDir.appendingPathComponent("profiles", isDirectory: true)
        try FileManager.default.createDirectory(at: profilesDir, withIntermediateDirectories: true)

        let patcher = ClashVergeConfigPatcher(vergeDir: vergeDir)

        let initialMerge = "mode: global\n"
        let initialScript = "function main(config) { return config; }\n"
        let initialDNS = "enable: true\nipv6: true\n"
        let initialRuntime = """
        mode: global
        tun:
          enable: false
          stack: system
        rules:
          - IP-CIDR,203.0.113.88/32,DIRECT
          - MATCH,DIRECT
        """

        try initialMerge.write(to: patcher.mergeYAMLURL, atomically: true, encoding: .utf8)
        try initialScript.write(to: patcher.scriptJSURL, atomically: true, encoding: .utf8)
        try initialDNS.write(to: patcher.dnsConfigURL, atomically: true, encoding: .utf8)
        try initialRuntime.write(to: patcher.runtimeConfigURL, atomically: true, encoding: .utf8)

        let app1 = ManagedApp(name: "Discord", bundleID: "com.hnc.Discord", bundlePath: "/Applications/Discord.app")
        let sets1 = RuleGenerator.generate(apps: [app1], masterEnabled: true, blockAllManaged: false)

        let mock = MockClashController(
            config: ClashConfig(mode: "rule", tun: ClashTUNConfig(enable: true)),
            rules: [
                ClashRule(type: "IP-CIDR", payload: "203.0.113.88/32", proxy: "DIRECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-WG"),
                ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
            ],
            ruleProviders: [
                "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: sets1.blockRules.count),
                "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: sets1.managedRules.count)
            ]
        )

        let result1 = try await patcher.applyAndReload(
            ruleSets: sets1,
            wgOutboundName: "US-WG",
            allowLAN: false,
            client: mock
        )

        // 验证 TUN 状态与运行态对齐为 true
        #expect(result1.alignedTUNEnabled == true)
        #expect(result1.ruleValidation.isValid == true)
        let runtimeAfter1 = try String(contentsOf: patcher.runtimeConfigURL, encoding: .utf8)
        #expect(runtimeAfter1.contains("  enable: true"))

        // 验证 reload 使用 payload + force=false（绝不使用 force=true，且不走 path 触发 SAFE_PATHS）
        let payloadReloads1 = await mock.reloadedPayloads
        #expect(payloadReloads1.count == 1)
        #expect(payloadReloads1[0].payload == runtimeAfter1)
        #expect(payloadReloads1[0].force == false)
        #expect(await mock.reloadCalls.isEmpty)
        #expect(await mock.getRulesCallCount == 1)

        // 验证 4 份文件各自生成了单一初始 .routeguard.bak
        #expect(try String(contentsOfFile: patcher.mergeYAMLURL.path + ".routeguard.bak", encoding: .utf8) == initialMerge)
        #expect(try String(contentsOfFile: patcher.scriptJSURL.path + ".routeguard.bak", encoding: .utf8) == initialScript)
        #expect(try String(contentsOfFile: patcher.dnsConfigURL.path + ".routeguard.bak", encoding: .utf8) == initialDNS)
        #expect(try String(contentsOfFile: patcher.runtimeConfigURL.path + ".routeguard.bak", encoding: .utf8) == initialRuntime)

        // 二次修补（更换应用与阻断状态），验证 .routeguard.bak 绝不被覆盖
        let app2 = ManagedApp(name: "Slack", bundleID: "com.tinyspeck.slackmacgap", bundlePath: "/Applications/Slack.app")
        let sets2 = RuleGenerator.generate(apps: [app1, app2], masterEnabled: true, blockAllManaged: true)

        await mock.setConfig(ClashConfig(mode: "rule", tun: ClashTUNConfig(enable: false)))
        // 模拟重载后缺少规则 -> 校验结果应准确报告失败
        await mock.setRules([ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")])

        let result2 = try await patcher.applyAndReload(
            ruleSets: sets2,
            wgOutboundName: "US-WG",
            allowLAN: false,
            client: mock
        )

        #expect(result2.alignedTUNEnabled == false)
        #expect(result2.ruleValidation.isValid == false)
        #expect(!result2.ruleValidation.issues.isEmpty)

        // .routeguard.bak 仍为最初始内容
        #expect(try String(contentsOfFile: patcher.mergeYAMLURL.path + ".routeguard.bak", encoding: .utf8) == initialMerge)
        #expect(try String(contentsOfFile: patcher.scriptJSURL.path + ".routeguard.bak", encoding: .utf8) == initialScript)
        #expect(try String(contentsOfFile: patcher.dnsConfigURL.path + ".routeguard.bak", encoding: .utf8) == initialDNS)
        #expect(try String(contentsOfFile: patcher.runtimeConfigURL.path + ".routeguard.bak", encoding: .utf8) == initialRuntime)

        // Script.js 未二次包装
        let finalScript = try String(contentsOf: patcher.scriptJSURL, encoding: .utf8)
        #expect(finalScript.components(separatedBy: "function __rgUserMain(").count - 1 == 1)
        #expect(finalScript.contains("PROCESS-NAME-REGEX,^Slack( |$)"))
    }

    @Test("Patched Script.js executes cleanly in JavaScriptCore, invokes __rgUserMain, and enforces rule order")
    func scriptJSRuntimeExecution() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let userScript = """
        function main(config, profileName) {
          config.userMarker = "from-user-" + profileName;
          return config;
        }
        """
        let patched = try patcher.patchScriptJS(
            userScript,
            ruleSets: ruleSets,
            wgOutboundName: "US-WG",
            allowLAN: false
        )

        guard let ctx = JSContext() else {
            Issue.record("Failed to create JSContext")
            return
        }
        var jsException: String?
        ctx.exceptionHandler = { _, exc in
            jsException = exc?.toString()
        }

        ctx.evaluateScript(patched)
        #expect(jsException == nil, "JS syntax/eval error: \(jsException ?? "")")

        let runner = """
        JSON.stringify(main({
          mode: "direct",
          ipv6: true,
          dns: { enable: true, ipv6: true },
          rules: [
            "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve",
            "RULE-SET,managed-apps,OLD-OUTBOUND",
            "DOMAIN-SUFFIX,apple.com,DIRECT",
            "MATCH,PROXY"
          ]
        }, "default"))
        """
        let jsonOut = ctx.evaluateScript(runner)?.toString() ?? ""
        #expect(jsException == nil, "JS runtime error: \(jsException ?? "")")

        let obj = try #require(JSONSerialization.jsonObject(with: Data(jsonOut.utf8)) as? [String: Any])
        #expect(obj["userMarker"] as? String == "from-user-default")
        #expect(obj["mode"] as? String == "rule")
        #expect(obj["ipv6"] as? Bool == false)
        #expect(obj["find-process-mode"] as? String == "always")

        let dns = try #require(obj["dns"] as? [String: Any])
        #expect(dns["respect-rules"] as? Bool == true)
        #expect(dns["ipv6"] as? Bool == false)
        let proxyNS = try #require(dns["proxy-server-nameserver"] as? [String])
        #expect(!proxyNS.isEmpty)

        let rules = try #require(obj["rules"] as? [String])
        #expect(rules == [
            "IP-CIDR,203.0.113.10/32,DIRECT,no-resolve",
            "RULE-SET,managed-apps-block,REJECT",
            "RULE-SET,managed-apps,US-WG",
            "DOMAIN-SUFFIX,apple.com,DIRECT",
            "MATCH,PROXY"
        ])
    }

    @Test("Regression: Preserves Clash Verge serde_yaml indentless sequences in dns_config.yaml and clash-verge.yaml and self-heals corrupted indentation")
    func serdeYAMLIndentlessSequencesAndSelfHeal() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        // 1. Real Clash Verge Rev 2.5.x serde_yaml format (indentless sequences under dns & rules)
        let realVergeDNS = """
        dns:
          enable: true
          ipv6: true
          proxy-server-nameserver:
          - https://doh.pub/dns-query
          - https://dns.alidns.com/dns-query
          - tls://223.5.5.5
          respect-rules: false
        """
        let patchedDNS = patcher.patchDNSConfigYAML(realVergeDNS)
        #expect(patchedDNS == patcher.patchDNSConfigYAML(patchedDNS))
        #expect(patchedDNS.contains("  ipv6: false"))
        #expect(patchedDNS.contains("  respect-rules: true"))
        // Must NOT inject duplicate 4-space defaults above existing 2-space indentless items
        #expect(!patchedDNS.contains("    - 223.5.5.5"))
        #expect(patchedDNS.contains("  - https://doh.pub/dns-query"))

        let realVergeRuntime = """
        mode: rule
        tun:
          enable: true
          stack: gvisor
        dns:
          enable: true
          ipv6: false
          proxy-server-nameserver:
          - 223.5.5.5
          - 119.29.29.29
        proxies:
        - name: US-Oregon-WG
          type: wireguard
        rules:
        - IP-CIDR,35.212.194.50/32,DIRECT,no-resolve
        - RULE-SET,private,DIRECT
        - MATCH,PROXY
        """
        let patchedRuntime = try patcher.patchRuntimeConfigYAML(
            realVergeRuntime,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            currentTUNEnabled: nil
        )
        #expect(patchedRuntime == (try patcher.patchRuntimeConfigYAML(
            patchedRuntime,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            currentTUNEnabled: nil
        )))
        // Preserves existing tun.enable=true when currentTUNEnabled is nil (offline sync)
        #expect(patchedRuntime.contains("  enable: true"))
        // Preserves 2-space indentless proxy-server-nameserver without injecting 4-space defaults
        #expect(!patchedRuntime.contains("    - 223.5.5.5"))
        #expect(patchedRuntime.contains("  - 119.29.29.29"))
        // Aligns rules to 0-space indentation matching existing serde_yaml rules
        let runtimeLines = patchedRuntime.components(separatedBy: "\n")
        #expect(runtimeLines.contains("- IP-CIDR,35.212.194.50/32,DIRECT,no-resolve"))
        #expect(runtimeLines.contains("- RULE-SET,managed-apps-block,REJECT"))
        #expect(runtimeLines.contains("- RULE-SET,managed-apps,US-Oregon-WG"))
        #expect(!runtimeLines.contains("  - RULE-SET,managed-apps-block,REJECT"))

        // 2. Self-heal previously corrupted mixed-indent YAML files
        let corruptedDNS = """
        dns:
          enable: true
          ipv6: false
          proxy-server-nameserver:
            - 223.5.5.5
            - 1.1.1.1
          - 223.5.5.5
          - https://doh.pub/dns-query
          respect-rules: true
        """
        let healedDNS = patcher.patchDNSConfigYAML(corruptedDNS)
        #expect(!healedDNS.contains("    - 223.5.5.5"))
        let healedDNSLines = healedDNS.components(separatedBy: "\n")
        #expect(healedDNSLines.filter { $0.contains("223.5.5.5") }.count == 1)
        #expect(healedDNSLines.contains("  - 223.5.5.5"))
        #expect(healedDNSLines.contains("  - 1.1.1.1"))
        #expect(healedDNSLines.contains("  - https://doh.pub/dns-query"))

        let corruptedRuntime = """
        mode: rule
        proxies:
        - name: US-Oregon-WG
          type: wireguard
        rules:
        - IP-CIDR,35.212.194.50/32,DIRECT,no-resolve
          - RULE-SET,managed-apps-block,REJECT
          - RULE-SET,managed-apps,US-Oregon-WG
        - MATCH,PROXY
        """
        let healedRuntime = try patcher.patchRuntimeConfigYAML(
            corruptedRuntime,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            currentTUNEnabled: true
        )
        let healedRuntimeLines = healedRuntime.components(separatedBy: "\n")
        #expect(healedRuntimeLines.contains("- RULE-SET,managed-apps-block,REJECT"))
        #expect(healedRuntimeLines.contains("- RULE-SET,managed-apps,US-Oregon-WG"))
        #expect(!healedRuntimeLines.contains("  - RULE-SET,managed-apps-block,REJECT"))
    }

    @Test("Regression: Script.js and clash-verge.yaml fail-closed to REJECT when switching to a profile lacking configured outbound")
    func missingOutboundFallsBackFailClosedToReject() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        // 1. Script.js in JavaScriptCore: profile with different proxy must NOT emit missing outbound (avoids verge-mihomo -t failure)
        let patchedJS = try patcher.patchScriptJS(
            "",
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false
        )

        guard let ctx = JSContext() else {
            Issue.record("Failed to create JSContext")
            return
        }
        var jsException: String?
        ctx.exceptionHandler = { _, exc in
            jsException = exc?.toString()
        }
        ctx.evaluateScript(patchedJS)
        #expect(jsException == nil, "JS eval error: \(jsException ?? "")")

        // Profile WITHOUT US-Oregon-WG (e.g. AWS-EU-North-WG) -> fail-closed to REJECT
        let missingProfileRunner = """
        JSON.stringify(main({
          proxies: [{ name: "AWS-EU-North-WG", type: "wireguard" }],
          "proxy-groups": [{ name: "Proxy", type: "select", proxies: ["AWS-EU-North-WG", "DIRECT"] }],
          rules: ["MATCH,Proxy"]
        }, "aws-eu"))
        """
        let missingOut = ctx.evaluateScript(missingProfileRunner)?.toString() ?? ""
        #expect(jsException == nil)
        let missingObj = try #require(JSONSerialization.jsonObject(with: Data(missingOut.utf8)) as? [String: Any])
        let missingRules = try #require(missingObj["rules"] as? [String])
        #expect(missingRules == [
            "RULE-SET,managed-apps-block,REJECT",
            "RULE-SET,managed-apps,REJECT",
            "MATCH,Proxy"
        ])

        // Profile WITH US-Oregon-WG -> routes to US-Oregon-WG
        let matchingProfileRunner = """
        JSON.stringify(main({
          proxies: [{ name: "US-Oregon-WG", type: "wireguard" }],
          "proxy-groups": [{ name: "PROXY", type: "select", proxies: ["US-Oregon-WG", "DIRECT"] }],
          rules: ["MATCH,PROXY"]
        }, "us-oregon"))
        """
        let matchingOut = ctx.evaluateScript(matchingProfileRunner)?.toString() ?? ""
        #expect(jsException == nil)
        let matchingObj = try #require(JSONSerialization.jsonObject(with: Data(matchingOut.utf8)) as? [String: Any])
        let matchingRules = try #require(matchingObj["rules"] as? [String])
        #expect(matchingRules == [
            "RULE-SET,managed-apps-block,REJECT",
            "RULE-SET,managed-apps,US-Oregon-WG",
            "MATCH,PROXY"
        ])

        // 2. patchRuntimeConfigYAML also falls back fail-closed to REJECT when YAML proxies lack configured outbound (e.g. FlClash -> Verge switch)
        let vergeYAMLWithDifferentProxy = """
        mode: rule
        proxies:
        - { name: "AWS-EU-North-WG", type: wireguard, server: 13.51.165.209 }
        rules:
        - MATCH,DIRECT
        """
        let patchedMissing = try patcher.patchRuntimeConfigYAML(
            vergeYAMLWithDifferentProxy,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-Reality",
            allowLAN: false,
            currentTUNEnabled: true
        )
        #expect(patchedMissing.contains("- RULE-SET,managed-apps,REJECT"))
        #expect(!patchedMissing.contains("US-Oregon-Reality"))

        let patchedPresent = try patcher.patchRuntimeConfigYAML(
            vergeYAMLWithDifferentProxy,
            ruleSets: ruleSets,
            wgOutboundName: "AWS-EU-North-WG",
            allowLAN: false,
            currentTUNEnabled: true
        )
        #expect(patchedPresent.contains("- RULE-SET,managed-apps,AWS-EU-North-WG"))
    }

    @Test("W8A: applyAndReload preserves tun.enable on transient getConfig failure, validates reloaded ruleCount, and allows Verge Service Mode helper path")
    func applyAndReloadPreservesTUNAndValidatesProviderRuleCount() async throws {
        actor VergeHardeningMockClient: ClashAPIControlling {
            var getConfigError: Error?
            var rules: [ClashRule]
            var providers: [String: ClashRuleProvider]

            init(getConfigError: Error?, rules: [ClashRule], providers: [String: ClashRuleProvider]) {
                self.getConfigError = getConfigError
                self.rules = rules
                self.providers = providers
            }

            func setProviders(_ providers: [String: ClashRuleProvider]) {
                self.providers = providers
            }

            func getConfig() async throws -> ClashConfig {
                if let getConfigError { throw getConfigError }
                return ClashConfig(mode: "rule", tun: ClashTUNConfig(enable: true))
            }

            func reloadConfig(path: String, force: Bool) async throws {}
            func patchConfig(_ body: [String: AnyCodableValue]) async throws {}
            func getRules() async throws -> ClashRulesResponse { ClashRulesResponse(rules: rules) }
            func getRuleProviders() async throws -> ClashRuleProvidersResponse { ClashRuleProvidersResponse(providers: providers) }
            func updateRuleProvider(name: String) async throws {}
            func getProxies() async throws -> ClashProxiesResponse { ClashProxiesResponse(proxies: [:]) }
            func measureProxyDelay(name: String, testURL: String, timeoutMs: Int) async throws -> Int { 20 }
            func getConnections() async throws -> ClashConnectionsSnapshot { ClashConnectionsSnapshot(connections: []) }
            func closeConnection(id: String) async throws {}
            func closeAllConnections() async throws {}
        }

        let vergeDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-verge-w8a-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: vergeDir) }

        let patcher = ClashVergeConfigPatcher(vergeDir: vergeDir)
        try FileManager.default.createDirectory(at: patcher.profilesDirectory, withIntermediateDirectories: true)

        let initialRuntime = """
        mode: rule
        tun:
          enable: true
          stack: gvisor
          auto-route: true
        rules:
          - MATCH,DIRECT
        """
        try initialRuntime.write(to: patcher.runtimeConfigURL, atomically: true, encoding: .utf8)

        let chrome = ManagedApp(name: "Google Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let sets = RuleGenerator.generate(apps: [chrome], masterEnabled: true, blockAllManaged: false)
        #expect(sets.managedRules.count >= 2)

        let mock = VergeHardeningMockClient(
            getConfigError: ClashAPIError.timeout,
            rules: [
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-WG"),
                ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
            ],
            providers: [
                "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: sets.blockRules.count),
                "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: sets.managedRules.count)
            ]
        )

        // 1. Transient getConfig() failure must preserve tun.enable: true on disk (NOT overwrite to false!)
        let preservedResult = try await patcher.applyAndReload(
            ruleSets: sets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            currentTUNEnabled: nil,
            client: mock
        )
        #expect(preservedResult.alignedTUNEnabled == true)
        #expect(preservedResult.ruleValidation.isValid == true)
        let runtimeAfter = try String(contentsOf: patcher.runtimeConfigURL, encoding: .utf8)
        #expect(runtimeAfter.contains("  enable: true"))
        #expect(!runtimeAfter.contains("  enable: false"))

        // 2. Reloaded managed-apps with stale ruleCount < expected must fail validation
        await mock.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 1)
        ])
        let staleResult = try await patcher.applyAndReload(
            ruleSets: sets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            currentTUNEnabled: nil,
            client: mock
        )
        #expect(staleResult.ruleValidation.isValid == false)
        #expect(staleResult.ruleValidation.issues.contains { $0.contains("managed-apps") && $0.contains("1") })

        // 3. Reloaded managed-apps-block with insufficient ruleCount when blocking must fail validation
        let blockedSets = RuleGenerator.generate(apps: [chrome], masterEnabled: true, blockAllManaged: true)
        #expect(blockedSets.blockRules.count >= 2)
        await mock.setProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: blockedSets.managedRules.count)
        ])
        let staleBlockResult = try await patcher.applyAndReload(
            ruleSets: blockedSets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            currentTUNEnabled: nil,
            client: mock
        )
        #expect(staleBlockResult.ruleValidation.isValid == false)
        #expect(staleBlockResult.ruleValidation.issues.contains { $0.contains("managed-apps-block") })

        // 4. Verge 2.5.10 Service Mode helper bundle path is whitelisted in GuardianRouteTable
        #expect(GuardianRouteTable.allowedClashPathPrefixes.contains(
            "/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle"
        ))
    }

    @Test("W8A: Service Mode SAFE_PATHS HTTP 400 is bypassed via payload reload with inline providers and pinned rules")
    func serviceModeSafePathsBypassViaPayloadReload() async throws {
        let vergeDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-verge-payload-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: vergeDir) }

        let patcher = ClashVergeConfigPatcher(vergeDir: vergeDir)
        try FileManager.default.createDirectory(at: patcher.profilesDirectory, withIntermediateDirectories: true)

        let initialRuntime = """
        mode: rule
        external-controller: 127.0.0.1:9097
        external-controller-unix: /var/run/clash-verge-service/users/501/verge-mihomo.sock
        tun:
          enable: true
          stack: gvisor
          auto-route: true
        proxies:
          - name: US-Oregon-WG
            type: wireguard
        rules:
          - IP-CIDR,203.0.113.88/32,DIRECT
          - MATCH,DIRECT
        """
        try initialRuntime.write(to: patcher.runtimeConfigURL, atomically: true, encoding: .utf8)

        let app = ManagedApp(name: "Google Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let sets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let mock = MockClashController(
            config: ClashConfig(mode: "rule", tun: ClashTUNConfig(enable: true)),
            rules: [
                ClashRule(type: "IP-CIDR", payload: "203.0.113.88/32", proxy: "DIRECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG"),
                ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
            ],
            ruleProviders: [
                "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", type: "inline", behavior: "classical", ruleCount: sets.blockRules.count),
                "managed-apps": ClashRuleProvider(name: "managed-apps", type: "inline", behavior: "classical", ruleCount: sets.managedRules.count)
            ]
        )
        await mock.setReloadPathError(
            ClashAPIError.httpError(
                statusCode: 400,
                body: "path is not subpath of home directory or SAFE_PATHS: /Users/admin/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/clash-verge.yaml \n allowed paths: [/Library/Application Support/clash-verge-service/users/501/runtime]"
            )
        )

        let result = try await patcher.applyAndReload(
            ruleSets: sets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            client: mock
        )
        #expect(result.ruleValidation.isValid == true)
        #expect(result.alignedTUNEnabled == true)

        let pathReloads = await mock.reloadCalls
        #expect(pathReloads.isEmpty)

        let payloadReloads = await mock.reloadedPayloads
        #expect(payloadReloads.count == 1)
        #expect(payloadReloads[0].force == false)

        let payloadYAML = payloadReloads[0].payload
        let diskYAML = try String(contentsOf: patcher.runtimeConfigURL, encoding: .utf8)
        #expect(payloadYAML == diskYAML)
        #expect(payloadYAML.contains("external-controller: 127.0.0.1:9097"))
        #expect(payloadYAML.contains("external-controller-unix: /var/run/clash-verge-service/users/501/verge-mihomo.sock"))
        #expect(payloadYAML.contains("managed-apps:"))
        #expect(payloadYAML.contains("managed-apps-block:"))
        #expect(payloadYAML.contains("type: inline"))
        #expect(payloadYAML.contains("RULE-SET,managed-apps-block,REJECT"))
        #expect(payloadYAML.contains("RULE-SET,managed-apps,US-Oregon-WG"))

        // Real YAML validation error on payload must NOT be hidden or retried via path
        await mock.resetHistory()
        await mock.setReloadPathError(nil)
        await mock.setReloadPayloadError(
            ClashAPIError.httpError(statusCode: 400, body: "yaml: line 10: did not find expected key")
        )
        await #expect(throws: ClashAPIError.self) {
            _ = try await patcher.applyAndReload(
                ruleSets: sets,
                wgOutboundName: "US-Oregon-WG",
                allowLAN: false,
                client: mock
            )
        }
        #expect(await mock.reloadCalls.isEmpty)

        // Explicit payload-unsupported HTTP 400 falls back to path reload with force=false
        await mock.resetHistory()
        await mock.setReloadPayloadError(
            ClashAPIError.httpError(statusCode: 400, body: #"{"message":"payload reload is unsupported"}"#)
        )
        let fallbackResult = try await patcher.applyAndReload(
            ruleSets: sets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            client: mock
        )
        #expect(fallbackResult.ruleValidation.isValid == true)
        let fallbackPathReloads = await mock.reloadCalls
        #expect(fallbackPathReloads.count == 1)
        #expect(fallbackPathReloads[0].path == patcher.runtimeConfigURL.path)
        #expect(fallbackPathReloads[0].force == false)
    }

    @Test("W8A: ClashAPIClient.reloadConfig(payload:force:false) sends PUT /configs?force=false with JSON payload over Unix Socket")
    func clashAPIClientReloadConfigPayloadOverUnixSocket() async throws {
        let sockPath = "/tmp/rg-payload-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(sockPath) }

        let serverFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(serverFD >= 0)
        defer { _ = Darwin.close(serverFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let pathBytes = Array(sockPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in pathBytes.enumerated() { raw[i] = b }
        }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(serverFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        #expect(Darwin.listen(serverFD, 4) == 0)

        let expectedSecret = "uds-payload-secret"
        let serverTask = Task.detached { () -> Data in
            let clientFD = Darwin.accept(serverFD, nil, nil)
            guard clientFD >= 0 else { return Data() }
            defer { _ = Darwin.close(clientFD) }

            var received = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            let headerDelimiter = Data("\r\n\r\n".utf8)
            var expectedTotalBytes: Int?

            while true {
                let n = Darwin.recv(clientFD, &buf, buf.count, 0)
                if n <= 0 { break }
                received.append(contentsOf: buf[0..<n])

                if expectedTotalBytes == nil, let sepRange = received.range(of: headerDelimiter) {
                    let headerText = String(decoding: received[..<sepRange.lowerBound], as: UTF8.self)
                    let contentLength = headerText
                        .components(separatedBy: "\r\n")
                        .first { $0.lowercased().hasPrefix("content-length:") }?
                        .split(separator: ":", maxSplits: 1)
                        .last
                        .flatMap { Int($0.trimmingCharacters(in: .whitespaces)) } ?? 0
                    expectedTotalBytes = sepRange.upperBound + contentLength
                }

                if let targetBytes = expectedTotalBytes, received.count >= targetBytes {
                    break
                }
            }

            let response = "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n"
            let respBytes = Array(response.utf8)
            _ = respBytes.withUnsafeBytes { ptr in
                Darwin.send(clientFD, ptr.baseAddress, ptr.count, 0)
            }
            return received
        }

        let payloadYAML = """
        mode: rule
        rule-providers:
          managed-apps:
            type: inline
            behavior: classical
            payload:
              - PROCESS-NAME-REGEX,^Google Chrome( |$)
        rules:
          - RULE-SET,managed-apps,US-Oregon-WG
          - MATCH,DIRECT
        """

        let client = try ClashAPIClient(urlString: "unix://\(sockPath)", secret: expectedSecret, timeoutInterval: 3.0)
        try await client.reloadConfig(payload: payloadYAML, force: false)
        let rawRequestData = await serverTask.value

        let headerDelimiter = Data("\r\n\r\n".utf8)
        let sepRange = try #require(rawRequestData.range(of: headerDelimiter))
        let headerString = String(decoding: rawRequestData[..<sepRange.lowerBound], as: UTF8.self)
        let bodyData = Data(rawRequestData[sepRange.upperBound...])

        let requestLine = headerString.components(separatedBy: "\r\n").first
        #expect(requestLine == "PUT /configs?force=false HTTP/1.1")
        #expect(headerString.contains("Authorization: Bearer \(expectedSecret)"))
        #expect(headerString.contains("Content-Type: application/json"))

        let decodedBody = try #require(JSONSerialization.jsonObject(with: bodyData) as? [String: String])
        #expect(decodedBody == ["payload": payloadYAML])
    }
}
