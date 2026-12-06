import Foundation
import JavaScriptCore
import Testing
@testable import RouteGuardCore

@Suite("SmartOutboundResolver, AppSettings v1.5 & Verge Script Hardening Tests")
struct SmartOutboundResolverTests {

    // MARK: - AppSettings Backward-Compatible Decoding

    @Test("Legacy AppSettings JSON without v1.5 fields decodes cleanly with sensible defaults")
    func legacyAppSettingsBackwardCompatibleDecoding() throws {
        let legacyJSON = """
        {
            "accessMode": "verge_controller",
            "clashAPIURL": "unix:///var/run/clash-verge-service/users/501/verge-mihomo.sock",
            "ruleProviderName": "managed-apps",
            "ruleProviderPath": "/tmp/managed-apps.yaml",
            "blockRuleProviderName": "managed-apps-block",
            "blockRuleProviderPath": "/tmp/managed-apps-block.yaml",
            "wgOutboundName": "US-Oregon-WG",
            "expectedEgressIP": "203.0.113.42",
            "onCoreDown": "block_network",
            "allowLAN": true,
            "masterEnabled": true,
            "blockAllManaged": false,
            "launchAtLogin": true,
            "onboardingCompleted": true
        }
        """

        let decoded = try JSONDecoder().decode(AppSettings.self, from: Data(legacyJSON.utf8))
        #expect(decoded.accessMode == .vergeController)
        #expect(decoded.wgOutboundName == "US-Oregon-WG")
        #expect(decoded.allowLAN == true)
        #expect(decoded.onboardingCompleted == true)
        // v1.5 defaults
        #expect(decoded.autoFollowActiveNode == true)
        #expect(decoded.outboundByClient == [:])

        // Empty JSON also decodes cleanly to default AppSettings
        let emptyDecoded = try JSONDecoder().decode(AppSettings.self, from: Data("{}".utf8))
        #expect(emptyDecoded == AppSettings())

        // Round-trip encode/decode preserves custom v1.5 fields
        var custom = decoded
        custom.autoFollowActiveNode = false
        custom.outboundByClient = [
            AccessMode.flClashController.rawValue: "US-Oregon-WG",
            AccessMode.vergeController.rawValue: "AWS-Stockholm-Reality"
        ]
        let encoded = try JSONEncoder().encode(custom)
        let roundTripped = try JSONDecoder().decode(AppSettings.self, from: encoded)
        #expect(roundTripped == custom)
        #expect(roundTripped.autoFollowActiveNode == false)
        #expect(roundTripped.outboundByClient[AccessMode.vergeController.rawValue] == "AWS-Stockholm-Reality")
    }

    // MARK: - Auto-Follow Nested Selector Resolution

    @Test("Auto-follow resolves nested Selector (GLOBAL -> PROXY -> US-Oregon-Reality) and follows node change")
    func autoFollowResolvesNestedSelectorAndSwitches() {
        let proxies: [String: ClashProxyInfo] = [
            "GLOBAL": ClashProxyInfo(
                name: "GLOBAL",
                type: "Selector",
                now: "PROXY",
                all: ["PROXY", "DIRECT", "US-Oregon-WG", "US-Oregon-Reality"]
            ),
            "PROXY": ClashProxyInfo(
                name: "PROXY",
                type: "Selector",
                now: "US-Oregon-Reality",
                all: ["US-Oregon-WG", "US-Oregon-Reality", "DIRECT"]
            ),
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
            "US-Oregon-Reality": ClashProxyInfo(name: "US-Oregon-Reality", type: "VLESS"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]

        // Switching from US-Oregon-WG to active selector leaf US-Oregon-Reality
        let switched = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: nil,
            proxies: proxies,
            autoFollowActiveNode: true
        )
        guard case .switchTo(let name, let type, let source, let detail) = switched else {
            Issue.record("Expected .switchTo, got \(switched)")
            return
        }
        #expect(name == "US-Oregon-Reality")
        #expect(type == "VLESS")
        #expect(source == .activeSelectorLeaf)
        #expect(detail.contains("PROXY"))

        // Already matching active leaf -> keepCurrent
        let kept = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-Reality",
            rememberedOutbound: nil,
            proxies: proxies,
            autoFollowActiveNode: true
        )
        #expect(kept == .keepCurrent(name: "US-Oregon-Reality", type: "VLESS"))
    }

    @Test("Auto-follow recursively walks Selector -> URLTest -> Leaf and prefers main leaf Selector over auxiliary DIRECT group")
    func autoFollowNestedURLTestAndCustomSelectorPriority() {
        let proxies: [String: ClashProxyInfo] = [
            "Apple": ClashProxyInfo(
                name: "Apple",
                type: "Selector",
                now: "DIRECT",
                all: ["DIRECT", "MyMainNodes"]
            ),
            "MyMainNodes": ClashProxyInfo(
                name: "MyMainNodes",
                type: "Selector",
                now: "AutoFast",
                all: ["AutoFast", "JP-Tokyo-Hysteria2", "SG-Reality"]
            ),
            "AutoFast": ClashProxyInfo(
                name: "AutoFast",
                type: "URLTest",
                now: "JP-Tokyo-Hysteria2",
                all: ["JP-Tokyo-Hysteria2", "SG-Reality"]
            ),
            "JP-Tokyo-Hysteria2": ClashProxyInfo(name: "JP-Tokyo-Hysteria2", type: "Hysteria2"),
            "SG-Reality": ClashProxyInfo(name: "SG-Reality", type: "VLESS"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]

        let result = SmartOutboundResolver.resolve(
            currentOutbound: "SG-Reality",
            rememberedOutbound: nil,
            proxies: proxies,
            autoFollowActiveNode: true
        )
        guard case .switchTo(let name, let type, let source, _) = result else {
            Issue.record("Expected .switchTo(JP-Tokyo-Hysteria2), got \(result)")
            return
        }
        #expect(name == "JP-Tokyo-Hysteria2")
        #expect(type == "Hysteria2")
        #expect(source == .activeSelectorLeaf)
    }

    // MARK: - Strict F1 / F4 Fail-Closed on Built-in Non-Proxies

    @Test("F1/F4 fail-closed: selecting DIRECT, REJECT, PASS, or COMPATIBLE in PROXY NEVER switches to it")
    func unsafeActiveSelectionBlocksFailClosed() {
        for builtIn in [("DIRECT", "Direct"), ("REJECT", "Reject"), ("PASS", "Pass"), ("COMPATIBLE", "Compatible")] {
            let proxies: [String: ClashProxyInfo] = [
                "PROXY": ClashProxyInfo(
                    name: "PROXY",
                    type: "Selector",
                    now: builtIn.0,
                    all: ["US-Oregon-WG", builtIn.0]
                ),
                "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
                builtIn.0: ClashProxyInfo(name: builtIn.0, type: builtIn.1)
            ]

            let result = SmartOutboundResolver.resolve(
                currentOutbound: "US-Oregon-WG",
                rememberedOutbound: "US-Oregon-WG",
                proxies: proxies,
                autoFollowActiveNode: true
            )
            guard case .unsafeActiveSelection(let name, let type, let reason) = result else {
                Issue.record("Expected .unsafeActiveSelection for \(builtIn.0), got \(result)")
                return
            }
            #expect(name == builtIn.0)
            #expect(type == builtIn.1)
            #expect(!reason.isEmpty)
        }
    }

    // MARK: - Cycle & Max Depth Protection

    @Test("Cycle protection (GroupA -> GroupB -> GroupA) and max depth (>6) terminate safely")
    func cycleAndMaxDepthProtection() {
        let cyclicProxies: [String: ClashProxyInfo] = [
            "PROXY": ClashProxyInfo(name: "PROXY", type: "Selector", now: "GroupA", all: ["GroupA"]),
            "GroupA": ClashProxyInfo(name: "GroupA", type: "Selector", now: "GroupB", all: ["GroupB"]),
            "GroupB": ClashProxyInfo(name: "GroupB", type: "Selector", now: "GroupA", all: ["GroupA"])
        ]

        #expect(SmartOutboundResolver.resolveActiveSelectorTarget(in: cyclicProxies) == nil)
        let cyclicResult = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: nil,
            proxies: cyclicProxies,
            autoFollowActiveNode: true
        )
        guard case .unavailable = cyclicResult else {
            Issue.record("Expected .unavailable for cyclic groups with no leaves, got \(cyclicResult)")
            return
        }

        // Depth 7 chain exceeds maxTraversalDepth (6) -> terminates safely as nil
        let deepProxies: [String: ClashProxyInfo] = [
            "PROXY": ClashProxyInfo(name: "PROXY", type: "Selector", now: "G1", all: ["G1"]),
            "G1": ClashProxyInfo(name: "G1", type: "URLTest", now: "G2", all: ["G2"]),
            "G2": ClashProxyInfo(name: "G2", type: "URLTest", now: "G3", all: ["G3"]),
            "G3": ClashProxyInfo(name: "G3", type: "URLTest", now: "G4", all: ["G4"]),
            "G4": ClashProxyInfo(name: "G4", type: "URLTest", now: "G5", all: ["G5"]),
            "G5": ClashProxyInfo(name: "G5", type: "URLTest", now: "G6", all: ["G6"]),
            "G6": ClashProxyInfo(name: "G6", type: "URLTest", now: "DeepLeaf", all: ["DeepLeaf"]),
            "DeepLeaf": ClashProxyInfo(name: "DeepLeaf", type: "WireGuard")
        ]
        #expect(SmartOutboundResolver.resolveActiveSelectorTarget(in: deepProxies) == nil)
    }

    // MARK: - Client Switch Remembered Outbound & Single-Leaf Fallback

    @Test("Flat config restores rememberedOutbound on client switch and falls back to sole leaf when unambiguous")
    func clientSwitchRememberedAndSingleLeafFallback() {
        let flatMultiLeaf: [String: ClashProxyInfo] = [
            "AWS-Stockholm-Reality": ClashProxyInfo(name: "AWS-Stockholm-Reality", type: "VLESS"),
            "JP-Tokyo-WG": ClashProxyInfo(name: "JP-Tokyo-WG", type: "WireGuard"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]

        // Current outbound from FlClash missing in Verge -> restores Verge's rememberedOutbound
        let restored = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: "AWS-Stockholm-Reality",
            proxies: flatMultiLeaf,
            autoFollowActiveNode: true
        )
        guard case .switchTo(let name, let type, let source, _) = restored else {
            Issue.record("Expected .switchTo(rememberedForClient), got \(restored)")
            return
        }
        #expect(name == "AWS-Stockholm-Reality")
        #expect(type == "VLESS")
        #expect(source == .rememberedForClient)

        // Multiple leaves with no selector and no remembered outbound -> unavailable
        let ambiguous = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: nil,
            proxies: flatMultiLeaf,
            autoFollowActiveNode: true
        )
        guard case .unavailable = ambiguous else {
            Issue.record("Expected .unavailable when multiple leaves exist without selector, got \(ambiguous)")
            return
        }

        // Single available leaf fallback when no selector exists
        let flatSingleLeaf: [String: ClashProxyInfo] = [
            "AWS-Stockholm-Reality": ClashProxyInfo(name: "AWS-Stockholm-Reality", type: "VLESS"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct"),
            "REJECT": ClashProxyInfo(name: "REJECT", type: "Reject")
        ]
        let singleFallback = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: nil,
            proxies: flatSingleLeaf,
            autoFollowActiveNode: true
        )
        guard case .switchTo(let soleName, let soleType, let soleSource, _) = singleFallback else {
            Issue.record("Expected .switchTo(singleAvailableLeaf), got \(singleFallback)")
            return
        }
        #expect(soleName == "AWS-Stockholm-Reality")
        #expect(soleType == "VLESS")
        #expect(soleSource == .singleAvailableLeaf)
    }

    // MARK: - Strict Lock Mode (autoFollowActiveNode == false)

    @Test("Strict lock mode stays pinned when Selector changes, restores remembered node on client switch, and stays fail-closed if missing")
    func strictLockModeBehavior() {
        let proxies: [String: ClashProxyInfo] = [
            "PROXY": ClashProxyInfo(
                name: "PROXY",
                type: "Selector",
                now: "US-Oregon-Reality",
                all: ["US-Oregon-WG", "US-Oregon-Reality", "DIRECT"]
            ),
            "US-Oregon-WG": ClashProxyInfo(name: "US-Oregon-WG", type: "WireGuard"),
            "US-Oregon-Reality": ClashProxyInfo(name: "US-Oregon-Reality", type: "VLESS"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]

        // Selector moved to US-Oregon-Reality, but strict lock keeps pinned US-Oregon-WG
        let pinned = SmartOutboundResolver.resolve(
            currentOutbound: "US-Oregon-WG",
            rememberedOutbound: nil,
            proxies: proxies,
            autoFollowActiveNode: false
        )
        #expect(pinned == .keepCurrent(name: "US-Oregon-WG", type: "WireGuard"))

        // Pinned node disappears (e.g. client switch) with remembered node for new client -> restores remembered node
        let clientSwitched = SmartOutboundResolver.resolve(
            currentOutbound: "Old-FlClash-Node",
            rememberedOutbound: "US-Oregon-Reality",
            proxies: proxies,
            autoFollowActiveNode: false
        )
        guard case .switchTo(let restoredName, let restoredType, let source, _) = clientSwitched else {
            Issue.record("Expected .switchTo(rememberedForClient) in strict lock mode, got \(clientSwitched)")
            return
        }
        #expect(restoredName == "US-Oregon-Reality")
        #expect(restoredType == "VLESS")
        #expect(source == .rememberedForClient)

        // Pinned node disappears and no valid remembered node -> stays fail-closed (.unavailable)
        let missing = SmartOutboundResolver.resolve(
            currentOutbound: "Disappeared-Node",
            rememberedOutbound: nil,
            proxies: proxies,
            autoFollowActiveNode: false
        )
        guard case .unavailable = missing else {
            Issue.record("Expected .unavailable when pinned node disappears, got \(missing)")
            return
        }

        // Explicitly configured strategy group or DIRECT stays fail-closed (.unavailable)
        let unsafePinned = SmartOutboundResolver.resolve(
            currentOutbound: "PROXY",
            rememberedOutbound: "US-Oregon-WG",
            proxies: proxies,
            autoFollowActiveNode: false
        )
        guard case .unavailable = unsafePinned else {
            Issue.record("Expected .unavailable when strict-locked to strategy group, got \(unsafePinned)")
            return
        }
    }

    // MARK: - ClashVergeConfigPatcher Hardening Regression Tests

    @Test("Hardened Verge Script.js never emits unknown outbound for proxies:null, proxies:[], proxy-providers, or blank Verge runtime configs")
    func vergeScriptHardeningFailsClosedToReject() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)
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

        let scenarios: [(name: String, configJSON: String)] = [
            ("proxies null", #"{ "proxies": null, "rules": ["MATCH,DIRECT"] }"#),
            ("proxies empty array", #"{ "proxies": [], "proxy-groups": [], "rules": ["MATCH,DIRECT"] }"#),
            ("proxy-providers only", #"{ "proxies": [], "proxy-providers": { "sub1": { "type": "http" } }, "proxy-groups": [{ "name": "PROXY", "type": "select", "use": ["sub1"] }], "rules": ["MATCH,PROXY"] }"#),
            ("group referencing node not in proxies", #"{ "proxies": null, "proxy-groups": [{ "name": "PROXY", "type": "select", "proxies": ["US-Oregon-WG"] }], "rules": ["MATCH,PROXY"] }"#),
            ("blank Verge runtime config with mixed-port/tun", #"{ "mixed-port": 7897, "tun": { "enable": true }, "rules": ["MATCH,DIRECT"] }"#)
        ]

        for scenario in scenarios {
            let out = ctx.evaluateScript("JSON.stringify(main(\(scenario.configJSON), \"test\"))")?.toString() ?? ""
            #expect(jsException == nil, "JS error in scenario '\(scenario.name)': \(jsException ?? "")")
            let obj = try #require(JSONSerialization.jsonObject(with: Data(out.utf8)) as? [String: Any])
            let rules = try #require(obj["rules"] as? [String])
            #expect(rules.contains("RULE-SET,managed-apps-block,REJECT"), "Missing block rule in '\(scenario.name)'")
            #expect(rules.contains("RULE-SET,managed-apps,REJECT"), "Expected fail-closed REJECT in '\(scenario.name)', got \(rules)")
            #expect(!rules.contains("RULE-SET,managed-apps,US-Oregon-WG"), "Must not emit unknown outbound in '\(scenario.name)'")
        }
    }

    @Test("Hardened Verge Merge.yaml strips stale RouteGuard rules and clash-verge.yaml handles empty proxies fail-closed")
    func vergeMergeAndRuntimeHardening() throws {
        let patcher = ClashVergeConfigPatcher()
        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let mergeWithStaleRules = """
        mode: rule
        prepend-rules:
          - RULE-SET,managed-apps-block,REJECT
          - RULE-SET,managed-apps,US-Oregon-WG
        rules:
          - RULE-SET,managed-apps,US-Oregon-WG
          - DOMAIN-SUFFIX,example.com,DIRECT
        """
        let patchedMerge1 = patcher.patchMergeYAML(mergeWithStaleRules, ruleSets: ruleSets)
        let patchedMerge2 = patcher.patchMergeYAML(patchedMerge1, ruleSets: ruleSets)
        #expect(patchedMerge1 == patchedMerge2)
        #expect(!patchedMerge1.contains("US-Oregon-WG"))
        #expect(!patchedMerge1.contains("prepend-rules:"))
        #expect(patchedMerge1.contains("DOMAIN-SUFFIX,example.com,DIRECT"))

        // clash-verge.yaml with `proxies: []` must fail-closed to REJECT
        let emptyProxiesRuntime = """
        mode: rule
        proxies: []
        rules:
          - MATCH,DIRECT
        """
        let patchedRuntime = try patcher.patchRuntimeConfigYAML(
            emptyProxiesRuntime,
            ruleSets: ruleSets,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            currentTUNEnabled: true
        )
        #expect(patchedRuntime.contains("RULE-SET,managed-apps,REJECT"))
        #expect(!patchedRuntime.contains("US-Oregon-WG"))
    }
}
