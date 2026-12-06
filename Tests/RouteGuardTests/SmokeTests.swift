import Foundation
import Testing
@testable import RouteGuardCore

@Suite("Phase 0 Smoke Tests")
struct SmokeTests {
    @Test("CoreDownAction migrates legacy quit and freeze to blockNetwork")
    func coreDownActionMigration() throws {
        let decoder = JSONDecoder()
        let quit = try decoder.decode(CoreDownAction.self, from: Data("\"quit\"".utf8))
        let freeze = try decoder.decode(CoreDownAction.self, from: Data("\"freeze\"".utf8))
        let disconnect = try decoder.decode(CoreDownAction.self, from: Data("\"disconnect_only\"".utf8))
        #expect(quit == .blockNetwork)
        #expect(freeze == .blockNetwork)
        #expect(disconnect == .disconnectOnly)
    }

    @Test("ClashRuleValidator allows concrete proxy leaf nodes and rejects strategy groups or built-in non-proxy outbounds (K5 v1.4)")
    func outboundSafetyValidation() {
        let proxies: [String: ClashProxyInfo] = [
            "US-WG": ClashProxyInfo(name: "US-WG", type: "WireGuard"),
            "US-Reality": ClashProxyInfo(name: "US-Reality", type: "Vless"),
            "SS-Node": ClashProxyInfo(name: "SS-Node", type: "Shadowsocks"),
            "Auto": ClashProxyInfo(name: "Auto", type: "URLTest", all: ["US-WG"]),
            "Select": ClashProxyInfo(name: "Select", type: "Selector", all: ["US-WG", "DIRECT"]),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct"),
            "REJECT": ClashProxyInfo(name: "REJECT", type: "Reject"),
            "COMPATIBLE": ClashProxyInfo(name: "COMPATIBLE", type: "Compatible")
        ]
        #expect(ClashRuleValidator.validateOutboundSafety(outboundName: "US-WG", proxies: proxies) == .validProxyLeaf)
        #expect(ClashRuleValidator.validateOutboundSafety(outboundName: "US-Reality", proxies: proxies) == .validProxyLeaf)
        #expect(ClashRuleValidator.validateOutboundSafety(outboundName: "SS-Node", proxies: proxies) == .validProxyLeaf)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "Auto", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "Select", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "DIRECT", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "REJECT", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "COMPATIBLE", proxies: proxies).isValid)
    }
}
