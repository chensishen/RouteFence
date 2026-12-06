import Foundation
import Testing
@testable import RouteGuardCore

@Suite("RuleGenerator Tests")
struct RuleGeneratorTests {
    @Test("Normal mode generates dual rule sets with K1 PROCESS-NAME-REGEX and EgressProbe")
    func normalModeDualRuleSetWithK1() {
        let chrome = ManagedApp(
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app",
            extraPaths: ["/usr/local/bin/chromedriver"],
            enabled: true
        )
        let disabledApp = ManagedApp(
            name: "Disabled App",
            bundleID: "com.example.disabled",
            bundlePath: "/Applications/Disabled.app",
            enabled: false
        )
        let probePath = "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"

        let result = RuleGenerator.generate(
            apps: [chrome, disabledApp],
            masterEnabled: true,
            blockAllManaged: false,
            egressProbePath: probePath
        )

        #expect(result.blockRules.isEmpty)
        #expect(result.blockYAML == "payload: []\n")

        // 包含 bundlePath（注意 /usr/local/bin 属于 /usr/ 受保护前缀会被过滤，下面测试非受保护 extraPath）
        #expect(result.managedRules.contains("PROCESS-PATH-REGEX,^/Applications/Google Chrome\\.app(/|$)"))
        // K1: 同时生成 PROCESS-NAME-REGEX
        #expect(result.managedRules.contains("PROCESS-NAME-REGEX,^Google Chrome( |$)"))
        // EgressProbe 常驻
        #expect(result.managedRules.contains("PROCESS-PATH-REGEX,^/Applications/RouteGuard\\.app/Contents/Helpers/EgressProbe(/|$)"))
        // 禁用应用不得出现
        #expect(!result.managedRules.contains { $0.contains("Disabled") })
        #expect(result.managedYAML.hasPrefix("payload:\n  - '"))
    }

    @Test("Extra user paths are included and deduplicated deterministically")
    func extraPathsAndDeduplication() {
        let app = ManagedApp(
            name: "Cursor",
            bundleID: "com.todesktop.cursor",
            bundlePath: "/Applications/Cursor.app",
            extraPaths: [
                "/opt/homebrew/bin/cursor-helper",
                "/opt/homebrew/bin/cursor-helper/",
                "/Applications/Cursor.app"
            ],
            enabled: true
        )
        let result = RuleGenerator.generate(
            apps: [app],
            masterEnabled: true,
            blockAllManaged: false
        )

        let expected = [
            "PROCESS-PATH-REGEX,^/Applications/Cursor\\.app(/|$)",
            "PROCESS-PATH-REGEX,^/opt/homebrew/bin/cursor-helper(/|$)",
            "PROCESS-NAME-REGEX,^Cursor( |$)"
        ]
        #expect(result.managedRules == expected)
    }

    @Test("blockAllManaged and forceBlockAll populate managed-apps-block with both path and K1 name rules")
    func blockModeAndForceBlockAllWithK1() {
        let telegram = ManagedApp(
            name: "Telegram",
            bundleID: "ru.keepcoder.Telegram",
            bundlePath: "/Applications/Telegram.app",
            enabled: true
        )
        let probePath = "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"

        let manualBlocked = RuleGenerator.generate(
            apps: [telegram],
            masterEnabled: true,
            blockAllManaged: true,
            forceBlockAll: false,
            egressProbePath: probePath
        )

        #expect(manualBlocked.blockRules.contains("PROCESS-PATH-REGEX,^/Applications/Telegram\\.app(/|$)"))
        #expect(manualBlocked.blockRules.contains("PROCESS-NAME-REGEX,^Telegram( |$)"))
        // 探针绝不进入 block 规则集，始终保留在 managed-apps 中
        #expect(!manualBlocked.blockRules.contains { $0.contains("EgressProbe") })
        #expect(manualBlocked.managedRules.contains("PROCESS-PATH-REGEX,^/Applications/RouteGuard\\.app/Contents/Helpers/EgressProbe(/|$)"))
        #expect(manualBlocked.blockYAML.contains("PROCESS-NAME-REGEX,^Telegram( |$)"))

        let lineDownBlocked = RuleGenerator.generate(
            apps: [telegram],
            masterEnabled: true,
            blockAllManaged: false,
            forceBlockAll: true,
            egressProbePath: probePath
        )
        #expect(lineDownBlocked.blockRules == manualBlocked.blockRules)
        #expect(lineDownBlocked.managedRules.contains { $0.contains("EgressProbe") })
    }

    @Test("masterEnabled false clears user apps from both rule sets while keeping EgressProbe")
    func masterDisabledSemantics() {
        let app = ManagedApp(
            name: "Slack",
            bundleID: "com.tinyspeck.slackmacgap",
            bundlePath: "/Applications/Slack.app",
            enabled: true
        )
        let probePath = "/Applications/RouteGuard.app/Contents/Helpers/EgressProbe"

        let result = RuleGenerator.generate(
            apps: [app],
            masterEnabled: false,
            blockAllManaged: true,
            forceBlockAll: true,
            egressProbePath: probePath
        )

        #expect(result.blockRules.isEmpty)
        #expect(result.blockYAML == "payload: []\n")
        #expect(result.managedRules == [
            "PROCESS-PATH-REGEX,^/Applications/RouteGuard\\.app/Contents/Helpers/EgressProbe(/|$)"
        ])
    }

    @Test("RE2 regex metacharacters and YAML single quotes are strictly escaped")
    func re2AndYAMLEscaping() {
        let specialApp = ManagedApp(
            name: "Foo+Bar (2.0) [Beta]",
            bundleID: "com.example.special",
            bundlePath: "/Applications/Bob's C++ (2.0) [Beta] $1.app",
            enabled: true
        )

        let result = RuleGenerator.generate(
            apps: [specialApp],
            masterEnabled: true,
            blockAllManaged: false
        )

        let expectedPathRule = "PROCESS-PATH-REGEX,^/Applications/Bob's C\\+\\+ \\(2\\.0\\) \\[Beta\\] \\$1\\.app(/|$)"
        let expectedNameRule = "PROCESS-NAME-REGEX,^Bob's C\\+\\+ \\(2\\.0\\) \\[Beta\\] \\$1( |$)"
        #expect(result.managedRules == [expectedPathRule, expectedNameRule])

        // YAML 单引号内 `'` 必须转义为 `''`
        #expect(result.managedYAML.contains("'PROCESS-PATH-REGEX,^/Applications/Bob''s C\\+\\+ \\(2\\.0\\) \\[Beta\\] \\$1\\.app(/|$)'"))
        #expect(result.managedYAML.contains("'PROCESS-NAME-REGEX,^Bob''s C\\+\\+ \\(2\\.0\\) \\[Beta\\] \\$1( |$)'"))
    }

    @Test("Newline and NUL injection attempts are rejected")
    func injectionPrevention() {
        let malicious = ManagedApp(
            name: "Evil\n- MATCH,DIRECT",
            bundleID: "com.example.evil",
            bundlePath: "/Applications/Evil.app\n- DOMAIN,evil.com,DIRECT",
            extraPaths: ["/opt/evil\0/bin"],
            enabled: true
        )

        let result = RuleGenerator.generate(
            apps: [malicious],
            masterEnabled: true,
            blockAllManaged: false
        )

        #expect(result.managedRules.isEmpty)
        #expect(result.managedYAML == "payload: []\n")

        let quoted = RuleGenerator.yamlSingleQuoted("a'b\nc\rd\0e")
        #expect(quoted == "'a''bcde'")
    }

    @Test("Protected system and Clash client paths are filtered out")
    func protectedPathsFiltered() {
        let protectedApps = [
            ManagedApp(name: "FlClash", bundleID: "com.follow.clash", bundlePath: "/Applications/FlClash.app", enabled: true),
            ManagedApp(name: "Clash Verge Rev", bundleID: "io.github.verge", bundlePath: "/Applications/Clash Verge Rev.app", enabled: true),
            ManagedApp(name: "RouteGuard", bundleID: "com.routeguard.app", bundlePath: "/Applications/RouteGuard.app", enabled: true),
            ManagedApp(name: "Safari", bundleID: "com.apple.Safari", bundlePath: "/System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app", enabled: true),
            ManagedApp(name: "SystemTool", bundleID: "com.apple.tool", bundlePath: "/usr/bin/curl", enabled: true)
        ]

        let result = RuleGenerator.generate(
            apps: protectedApps,
            masterEnabled: true,
            blockAllManaged: true
        )

        #expect(result.managedRules.isEmpty)
        #expect(result.blockRules.isEmpty)
    }

    @Test("Atomic file write replaces target cleanly with no leftover temp files")
    func atomicWriteAndOnlyIfChanged() throws {
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-rulegenerator-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let managedURL = tempDir.appendingPathComponent("managed.yaml")
        let blockURL = tempDir.appendingPathComponent("block.yaml")

        let app = ManagedApp(name: "Firefox", bundleID: "org.mozilla.firefox", bundlePath: "/Applications/Firefox.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        try RuleGenerator.writeRuleSets(ruleSets, managedURL: managedURL, blockURL: blockURL)
        #expect(try String(contentsOf: managedURL, encoding: .utf8) == ruleSets.managedYAML)
        #expect(try String(contentsOf: blockURL, encoding: .utf8) == "payload: []\n")

        // 覆写更新并验证无临时文件残留
        let blockedSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: true)
        try RuleGenerator.writeRuleSets(blockedSets, managedURL: managedURL, blockURL: blockURL)
        #expect(try String(contentsOf: blockURL, encoding: .utf8) == blockedSets.blockYAML)

        // onlyIfChanged 不覆写相同内容
        try RuleGenerator.writeAtomic(content: blockedSets.blockYAML, to: blockURL, onlyIfChanged: true)

        let entries = try FileManager.default.contentsOfDirectory(atPath: tempDir.path)
        #expect(entries.filter { $0.contains(".routeguard.tmp.") }.isEmpty)
    }
}
