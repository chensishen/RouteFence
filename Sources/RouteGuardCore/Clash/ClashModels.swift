import Foundation

// MARK: - Clash API Errors & Endpoints

public enum ClashAPIError: Error, LocalizedError, Equatable, Sendable {
    case invalidEndpoint(String)
    case nonLoopbackRejected(String)
    case httpError(statusCode: Int, body: String)
    case networkError(String)
    case decodingError(String)
    case timeout

    public var errorDescription: String? {
        switch self {
        case .invalidEndpoint(let raw): return "无效的 Clash 控制接口地址：\(raw)"
        case .nonLoopbackRejected(let host): return "安全拒绝非本机回环控制地址：\(host)"
        case .httpError(let code, let body): return "Clash API 返回 HTTP \(code)：\(body)"
        case .networkError(let msg): return "Clash API 连接失败：\(msg)"
        case .decodingError(let msg): return "Clash API 响应解析失败：\(msg)"
        case .timeout: return "Clash API 请求超时"
        }
    }
}

public enum ClashEndpoint: Equatable, Sendable {
    case http(URL)
    case unixSocket(String)

    public var rawString: String {
        switch self {
        case .http(let url): return url.absoluteString
        case .unixSocket(let path): return "unix://\(path)"
        }
    }

    public static func parse(_ raw: String) throws -> ClashEndpoint {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ClashAPIError.invalidEndpoint(raw)
        }
        guard !trimmed.contains("\n"), !trimmed.contains("\r"), !trimmed.contains("\0") else {
            throw ClashAPIError.invalidEndpoint(raw)
        }

        if trimmed.hasPrefix("unix://") {
            let path = String(trimmed.dropFirst("unix://".count))
            guard path.hasPrefix("/"), !path.contains("..") else {
                throw ClashAPIError.invalidEndpoint(raw)
            }
            return .unixSocket(path)
        }
        if trimmed.hasPrefix("/") {
            guard !trimmed.contains("..") else {
                throw ClashAPIError.invalidEndpoint(raw)
            }
            return .unixSocket(trimmed)
        }

        let candidate = trimmed.contains("://") ? trimmed : "http://\(trimmed)"
        guard let url = URL(string: candidate),
              let scheme = url.scheme?.lowercased(),
              (scheme == "http" || scheme == "https"),
              let host = url.host?.lowercased(), !host.isEmpty else {
            throw ClashAPIError.invalidEndpoint(raw)
        }

        let allowedHosts: Set<String> = ["127.0.0.1", "localhost", "::1", "[::1]"]
        guard allowedHosts.contains(host) else {
            throw ClashAPIError.nonLoopbackRejected(host)
        }
        return .http(url)
    }
}

// MARK: - Clash REST / UDS Payloads

public struct ClashTUNConfig: Codable, Equatable, Sendable {
    public var enable: Bool?
    public var stack: String?
    public var autoRoute: Bool?
    public var dnsHijack: [String]?

    enum CodingKeys: String, CodingKey {
        case enable
        case stack
        case autoRoute = "auto-route"
        case dnsHijack = "dns-hijack"
    }

    public init(enable: Bool? = nil, stack: String? = nil, autoRoute: Bool? = nil, dnsHijack: [String]? = nil) {
        self.enable = enable
        self.stack = stack
        self.autoRoute = autoRoute
        self.dnsHijack = dnsHijack
    }
}

public struct ClashDNSConfig: Codable, Equatable, Sendable {
    public var enable: Bool?
    public var ipv6: Bool?
    public var respectRules: Bool?
    public var enhancedMode: String?
    public var fakeIPRange: String?
    public var proxyServerNameserver: [String]?
    public var nameserver: [String]?

    enum CodingKeys: String, CodingKey {
        case enable
        case ipv6
        case respectRules = "respect-rules"
        case enhancedMode = "enhanced-mode"
        case fakeIPRange = "fake-ip-range"
        case proxyServerNameserver = "proxy-server-nameserver"
        case nameserver
    }

    public init(
        enable: Bool? = nil,
        ipv6: Bool? = nil,
        respectRules: Bool? = nil,
        enhancedMode: String? = nil,
        fakeIPRange: String? = nil,
        proxyServerNameserver: [String]? = nil,
        nameserver: [String]? = nil
    ) {
        self.enable = enable
        self.ipv6 = ipv6
        self.respectRules = respectRules
        self.enhancedMode = enhancedMode
        self.fakeIPRange = fakeIPRange
        self.proxyServerNameserver = proxyServerNameserver
        self.nameserver = nameserver
    }
}

public struct ClashConfig: Codable, Equatable, Sendable {
    public var mode: String?
    public var ipv6: Bool?
    public var findProcessMode: String?
    public var allowLan: Bool?
    public var tun: ClashTUNConfig?
    public var dns: ClashDNSConfig?

    enum CodingKeys: String, CodingKey {
        case mode
        case ipv6
        case findProcessMode = "find-process-mode"
        case allowLan = "allow-lan"
        case tun
        case dns
    }

    public init(
        mode: String? = nil,
        ipv6: Bool? = nil,
        findProcessMode: String? = nil,
        allowLan: Bool? = nil,
        tun: ClashTUNConfig? = nil,
        dns: ClashDNSConfig? = nil
    ) {
        self.mode = mode
        self.ipv6 = ipv6
        self.findProcessMode = findProcessMode
        self.allowLan = allowLan
        self.tun = tun
        self.dns = dns
    }
}

public struct ClashRule: Codable, Equatable, Sendable {
    public var type: String
    public var payload: String
    public var proxy: String
    public var size: Int?

    public init(type: String, payload: String, proxy: String, size: Int? = nil) {
        self.type = type
        self.payload = payload
        self.proxy = proxy
        self.size = size
    }
}

public struct ClashRulesResponse: Codable, Equatable, Sendable {
    public var rules: [ClashRule]

    public init(rules: [ClashRule] = []) {
        self.rules = rules
    }
}

public struct ClashRuleProvider: Codable, Equatable, Sendable {
    public var name: String?
    public var type: String?
    public var vehicleType: String?
    public var behavior: String?
    public var ruleCount: Int?
    public var updatedAt: String?

    public init(
        name: String? = nil,
        type: String? = nil,
        vehicleType: String? = nil,
        behavior: String? = nil,
        ruleCount: Int? = nil,
        updatedAt: String? = nil
    ) {
        self.name = name
        self.type = type
        self.vehicleType = vehicleType
        self.behavior = behavior
        self.ruleCount = ruleCount
        self.updatedAt = updatedAt
    }
}

public struct ClashRuleProvidersResponse: Codable, Equatable, Sendable {
    public var providers: [String: ClashRuleProvider]

    public init(providers: [String: ClashRuleProvider] = [:]) {
        self.providers = providers
    }
}

public struct ClashProxyInfo: Codable, Equatable, Sendable {
    public var name: String
    public var type: String
    public var now: String?
    public var all: [String]?
    public var udp: Bool?

    public init(name: String, type: String, now: String? = nil, all: [String]? = nil, udp: Bool? = nil) {
        self.name = name
        self.type = type
        self.now = now
        self.all = all
        self.udp = udp
    }

    public static let strategyGroupTypes: Set<String> = [
        "selector", "fallback", "urltest", "url-test", "loadbalance", "load-balance", "relay"
    ]

    /// Clash / Mihomo 内建直连、放行或阻断伪出站类型（禁止作为专属代理线路）
    public static let builtInNonProxyTypes: Set<String> = [
        "direct", "reject", "rejectdrop", "reject-drop", "pass", "passrule", "pass-rule", "compatible"
    ]

    public static let builtInNonProxyNames: Set<String> = [
        "DIRECT", "REJECT", "REJECT-DROP", "PASS", "PASS-RULE", "COMPATIBLE"
    ]

    public static func isStrategyGroupType(_ type: String) -> Bool {
        strategyGroupTypes.contains(type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    public static func isBuiltInNonProxyType(_ type: String) -> Bool {
        builtInNonProxyTypes.contains(type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased())
    }

    public static func isWireGuardLeafType(_ type: String) -> Bool {
        let normalized = type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return normalized == "wireguard"
    }

    public var isStrategyGroup: Bool {
        Self.isStrategyGroupType(type) || (all != nil && !(all?.isEmpty ?? true))
    }

    public var isBuiltInNonProxy: Bool {
        Self.isBuiltInNonProxyType(type)
            || Self.builtInNonProxyNames.contains(name.trimmingCharacters(in: .whitespacesAndNewlines).uppercased())
    }

    /// 任意非策略组、非内建伪出站的真实独立代理叶子节点（支持 WireGuard / VLESS / VMess / SS / Trojan / Hysteria2 / TUIC / SOCKS5 等）
    public var isSelectableProxyLeaf: Bool {
        !isStrategyGroup
            && !isBuiltInNonProxy
            && !type.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    public var isWireGuardLeaf: Bool {
        !isStrategyGroup && Self.isWireGuardLeafType(type)
    }
}

public struct ClashProxiesResponse: Codable, Equatable, Sendable {
    public var proxies: [String: ClashProxyInfo]

    public init(proxies: [String: ClashProxyInfo] = [:]) {
        self.proxies = proxies
    }
}

public struct ClashProxyProvider: Codable, Equatable, Sendable {
    public var name: String?
    public var type: String?
    public var vehicleType: String?
    public var proxies: [ClashProxyInfo]?

    public init(name: String? = nil, type: String? = nil, vehicleType: String? = nil, proxies: [ClashProxyInfo]? = nil) {
        self.name = name
        self.type = type
        self.vehicleType = vehicleType
        self.proxies = proxies
    }
}

public struct ClashProxyProvidersResponse: Codable, Equatable, Sendable {
    public var providers: [String: ClashProxyProvider]

    public init(providers: [String: ClashProxyProvider] = [:]) {
        self.providers = providers
    }
}

public struct ClashDelayResponse: Codable, Equatable, Sendable {
    public var delay: Int?
    public var message: String?

    public init(delay: Int? = nil, message: String? = nil) {
        self.delay = delay
        self.message = message
    }
}

public struct ClashConnectionMetadata: Codable, Equatable, Sendable {
    public var network: String?
    public var type: String?
    public var sourceIP: String?
    public var destinationIP: String?
    public var sourcePort: String?
    public var destinationPort: String?
    public var host: String?
    public var process: String?
    public var processPath: String?

    public init(
        network: String? = nil,
        type: String? = nil,
        sourceIP: String? = nil,
        destinationIP: String? = nil,
        sourcePort: String? = nil,
        destinationPort: String? = nil,
        host: String? = nil,
        process: String? = nil,
        processPath: String? = nil
    ) {
        self.network = network
        self.type = type
        self.sourceIP = sourceIP
        self.destinationIP = destinationIP
        self.sourcePort = sourcePort
        self.destinationPort = destinationPort
        self.host = host
        self.process = process
        self.processPath = processPath
    }
}

public struct ClashConnection: Codable, Equatable, Sendable {
    public var id: String
    public var metadata: ClashConnectionMetadata
    public var upload: Int64
    public var download: Int64
    public var start: String?
    public var chains: [String]
    public var rule: String?
    public var rulePayload: String?

    public init(
        id: String,
        metadata: ClashConnectionMetadata = ClashConnectionMetadata(),
        upload: Int64 = 0,
        download: Int64 = 0,
        start: String? = nil,
        chains: [String] = [],
        rule: String? = nil,
        rulePayload: String? = nil
    ) {
        self.id = id
        self.metadata = metadata
        self.upload = upload
        self.download = download
        self.start = start
        self.chains = chains
        self.rule = rule
        self.rulePayload = rulePayload
    }

    /// Mihomo `chains.first` 为实际终端出站
    public var terminalOutbound: String {
        chains.first ?? ""
    }
}

public struct ClashConnectionsSnapshot: Codable, Equatable, Sendable {
    public var downloadTotal: Int64?
    public var uploadTotal: Int64?
    public var connections: [ClashConnection]?

    public init(downloadTotal: Int64? = nil, uploadTotal: Int64? = nil, connections: [ClashConnection]? = []) {
        self.downloadTotal = downloadTotal
        self.uploadTotal = uploadTotal
        self.connections = connections
    }
}

public struct ClashDiscoveryResult: Equatable, Sendable {
    public var accessMode: AccessMode
    public var apiURL: String
    public var secret: String
    public var configPath: String
    public var activeProfilePath: String?
    public var isServiceMode: Bool
    public var detectedClients: [AccessMode]

    public init(
        accessMode: AccessMode,
        apiURL: String,
        secret: String = "",
        configPath: String,
        activeProfilePath: String? = nil,
        isServiceMode: Bool = false,
        detectedClients: [AccessMode] = []
    ) {
        self.accessMode = accessMode
        self.apiURL = apiURL
        self.secret = secret
        self.configPath = configPath
        self.activeProfilePath = activeProfilePath
        self.isServiceMode = isServiceMode
        self.detectedClients = detectedClients
    }
}

// MARK: - Protocol for Testing & Dependency Injection

public protocol ClashAPIControlling: Sendable {
    func getConfig() async throws -> ClashConfig
    func reloadConfig(path: String, force: Bool) async throws
    func reloadConfig(payload: String, force: Bool) async throws
    func patchConfig(_ body: [String: AnyCodableValue]) async throws
    func getRules() async throws -> ClashRulesResponse
    func getRuleProviders() async throws -> ClashRuleProvidersResponse
    func updateRuleProvider(name: String) async throws
    func getProxies() async throws -> ClashProxiesResponse
    func getProxyProviders() async throws -> ClashProxyProvidersResponse
    func measureProxyDelay(name: String, testURL: String, timeoutMs: Int) async throws -> Int
    func getConnections() async throws -> ClashConnectionsSnapshot
    func closeConnection(id: String) async throws
    func closeAllConnections() async throws
}

public extension ClashAPIControlling {
    func reloadConfig(payload: String, force: Bool) async throws {
        // Default no-op for minimal mocks that only override path-based reload
    }

    func getProxyProviders() async throws -> ClashProxyProvidersResponse {
        ClashProxyProvidersResponse(providers: [:])
    }
}

public enum AnyCodableValue: Codable, Equatable, Sendable {
    case string(String)
    case int(Int)
    case bool(Bool)
    case object([String: AnyCodableValue])
    case array([AnyCodableValue])

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let v = try? container.decode(Bool.self) { self = .bool(v); return }
        if let v = try? container.decode(Int.self) { self = .int(v); return }
        if let v = try? container.decode(String.self) { self = .string(v); return }
        if let v = try? container.decode([AnyCodableValue].self) { self = .array(v); return }
        if let v = try? container.decode([String: AnyCodableValue].self) { self = .object(v); return }
        throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unsupported JSON value")
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .string(let v): try container.encode(v)
        case .int(let v): try container.encode(v)
        case .bool(let v): try container.encode(v)
        case .object(let v): try container.encode(v)
        case .array(let v): try container.encode(v)
        }
    }
}
