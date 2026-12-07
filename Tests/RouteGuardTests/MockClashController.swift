import Foundation
@testable import RouteGuardCore

/// 线程安全的 Clash 控制接口 Mock（actor 自动满足 Swift 6 Sendable 隔离）
actor MockClashController: ClashAPIControlling {
    struct ReloadCall: Equatable, Sendable {
        let path: String
        let force: Bool
    }

    struct DelayCall: Equatable, Sendable {
        let name: String
        let testURL: String
        let timeoutMs: Int
    }

    var config: ClashConfig
    var rules: [ClashRule]
    var ruleProviders: [String: ClashRuleProvider]
    var proxies: [String: ClashProxyInfo]
    var delays: [String: Int]
    var connectionsSnapshot: ClashConnectionsSnapshot

    var getConfigError: Error?
    var reloadConfigError: Error?
    var reloadPathError: Error?
    var reloadPayloadError: Error?
    var patchConfigError: Error?
    var getRulesError: Error?
    var getRuleProvidersError: Error?
    var updateRuleProviderError: Error?
    var getProxiesError: Error?
    var measureDelayError: Error?
    var getConnectionsError: Error?
    var closeConnectionError: Error?
    var closeAllConnectionsError: Error?

    private(set) var getConfigCallCount: Int = 0
    private(set) var reloadCalls: [ReloadCall] = []
    private(set) var reloadedPayloads: [(payload: String, force: Bool)] = []
    private(set) var patchCalls: [[String: AnyCodableValue]] = []
    private(set) var getRulesCallCount: Int = 0
    private(set) var updatedRuleProviders: [String] = []
    private(set) var delayCalls: [DelayCall] = []
    private(set) var closedConnectionIDs: [String] = []
    private(set) var closeAllConnectionsCallCount: Int = 0

    init(
        config: ClashConfig = ClashConfig(
            mode: "rule",
            ipv6: false,
            findProcessMode: "always",
            tun: ClashTUNConfig(enable: true, stack: "gvisor"),
            dns: ClashDNSConfig(enable: true, ipv6: false, respectRules: true, proxyServerNameserver: ["223.5.5.5"])
        ),
        rules: [ClashRule] = [],
        ruleProviders: [String: ClashRuleProvider] = [:],
        proxies: [String: ClashProxyInfo] = [:],
        delays: [String: Int] = [:],
        connectionsSnapshot: ClashConnectionsSnapshot = ClashConnectionsSnapshot()
    ) {
        self.config = config
        self.rules = rules
        self.ruleProviders = ruleProviders
        self.proxies = proxies
        self.delays = delays
        self.connectionsSnapshot = connectionsSnapshot
    }

    // MARK: - Mutation Helpers for Tests

    func setConfig(_ newConfig: ClashConfig) {
        self.config = newConfig
    }

    func setRules(_ newRules: [ClashRule]) {
        self.rules = newRules
    }

    func setRuleProviders(_ providers: [String: ClashRuleProvider]) {
        self.ruleProviders = providers
    }

    func setProxies(_ proxies: [String: ClashProxyInfo]) {
        self.proxies = proxies
    }

    func setDelay(name: String, delayMs: Int) {
        self.delays[name] = delayMs
    }

    func setConnections(_ snapshot: ClashConnectionsSnapshot) {
        self.connectionsSnapshot = snapshot
    }

    func setReloadPathError(_ error: Error?) {
        self.reloadPathError = error
    }

    func setReloadPayloadError(_ error: Error?) {
        self.reloadPayloadError = error
    }

    func resetHistory() {
        getConfigCallCount = 0
        reloadCalls.removeAll()
        reloadedPayloads.removeAll()
        patchCalls.removeAll()
        getRulesCallCount = 0
        updatedRuleProviders.removeAll()
        delayCalls.removeAll()
        closedConnectionIDs.removeAll()
        closeAllConnectionsCallCount = 0
    }

    // MARK: - ClashAPIControlling

    func getConfig() async throws -> ClashConfig {
        getConfigCallCount += 1
        if let err = getConfigError { throw err }
        return config
    }

    func reloadConfig(path: String, force: Bool) async throws {
        reloadCalls.append(ReloadCall(path: path, force: force))
        if let err = reloadPathError ?? reloadConfigError { throw err }
    }

    func reloadConfig(payload: String, force: Bool) async throws {
        reloadedPayloads.append((payload: payload, force: force))
        if let err = reloadPayloadError ?? reloadConfigError { throw err }
    }

    func patchConfig(_ body: [String: AnyCodableValue]) async throws {
        patchCalls.append(body)
        if let err = patchConfigError { throw err }
    }

    func getRules() async throws -> ClashRulesResponse {
        getRulesCallCount += 1
        if let err = getRulesError { throw err }
        return ClashRulesResponse(rules: rules)
    }

    func getRuleProviders() async throws -> ClashRuleProvidersResponse {
        if let err = getRuleProvidersError { throw err }
        return ClashRuleProvidersResponse(providers: ruleProviders)
    }

    func updateRuleProvider(name: String) async throws {
        updatedRuleProviders.append(name)
        if let err = updateRuleProviderError { throw err }
    }

    func getProxies() async throws -> ClashProxiesResponse {
        if let err = getProxiesError { throw err }
        return ClashProxiesResponse(proxies: proxies)
    }

    func measureProxyDelay(name: String, testURL: String, timeoutMs: Int) async throws -> Int {
        delayCalls.append(DelayCall(name: name, testURL: testURL, timeoutMs: timeoutMs))
        if let err = measureDelayError { throw err }
        guard let value = delays[name] else {
            throw ClashAPIError.timeout
        }
        return value
    }

    func getConnections() async throws -> ClashConnectionsSnapshot {
        if let err = getConnectionsError { throw err }
        return connectionsSnapshot
    }

    func closeConnection(id: String) async throws {
        closedConnectionIDs.append(id)
        if let err = closeConnectionError { throw err }
    }

    func closeAllConnections() async throws {
        closeAllConnectionsCallCount += 1
        if let err = closeAllConnectionsError { throw err }
    }
}
