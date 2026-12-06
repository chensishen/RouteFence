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

    @Test("ClashRuleValidator rejects strategy groups and non-WireGuard outbounds (K5)")
    func outboundSafetyValidation() {
        let proxies: [String: ClashProxyInfo] = [
            "US-WG": ClashProxyInfo(name: "US-WG", type: "WireGuard"),
            "Auto": ClashProxyInfo(name: "Auto", type: "URLTest", all: ["US-WG"]),
            "Select": ClashProxyInfo(name: "Select", type: "Selector", all: ["US-WG", "DIRECT"]),
            "SS-Node": ClashProxyInfo(name: "SS-Node", type: "Shadowsocks"),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct")
        ]
        #expect(ClashRuleValidator.validateOutboundSafety(outboundName: "US-WG", proxies: proxies) == .validWireGuardLeaf)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "Auto", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "Select", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "SS-Node", proxies: proxies).isValid)
        #expect(!ClashRuleValidator.validateOutboundSafety(outboundName: "DIRECT", proxies: proxies).isValid)
    }
}
