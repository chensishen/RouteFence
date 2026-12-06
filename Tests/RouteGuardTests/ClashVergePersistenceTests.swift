import Foundation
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

        let mock = MockClashController(
            config: ClashConfig(mode: "rule", tun: ClashTUNConfig(enable: true)),
            rules: [
                ClashRule(type: "IP-CIDR", payload: "203.0.113.88/32", proxy: "DIRECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
                ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-WG"),
                ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
            ]
        )

        let app1 = ManagedApp(name: "Discord", bundleID: "com.hnc.Discord", bundlePath: "/Applications/Discord.app")
        let sets1 = RuleGenerator.generate(apps: [app1], masterEnabled: true, blockAllManaged: false)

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

        // 验证 reload 使用 force=false（绝不使用 force=true）
        let reloads1 = await mock.reloadCalls
        #expect(reloads1.count == 1)
        #expect(reloads1[0].path == patcher.runtimeConfigURL.path)
        #expect(reloads1[0].force == false)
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
}
