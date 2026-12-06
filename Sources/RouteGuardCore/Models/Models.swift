import Foundation

// MARK: - Paths & Constants

public enum RouteGuardPaths {
    public static let bundleIdentifier = "com.routeguard.app"
    public static let productDisplayName = "RouteFence"
    public static let productChineseName = "线路围栏"
    public static let daemonBinaryVersion = "0.2.0"

    public static var appSupportDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("RouteGuard", isDirectory: true)
    }

    public static var databaseURL: URL {
        appSupportDirectory.appendingPathComponent("routeguard.sqlite")
    }

    public static let embeddedDirectory = "/Library/Application Support/RouteGuard/embedded"
    public static let installedDaemonBinaryPath = "/Library/Application Support/RouteGuard/embedded/RouteGuardDaemon"
    public static let installedMihomoBinaryPath = "/Library/Application Support/RouteGuard/embedded/mihomo"
    public static let daemonSocketPath = "/var/run/routeguard-daemon.sock"
    public static let guardianRuntimeDirectory = "/var/run/routeguard-guardian"
    public static let guardianLockPath = "/var/run/routeguard-guardian/daemon.lock"
    public static let legacyLaunchDaemonPlist = "/Library/LaunchDaemons/com.routeguard.daemon.plist"

    public static var flClashConfigDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("com.follow.clash", isDirectory: true)
    }

    public static var clashVergeConfigDirectory: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support", isDirectory: true)
        return base.appendingPathComponent("io.github.clash-verge-rev.clash-verge-rev", isDirectory: true)
    }

    public static func clashVergeServiceSocketPath(uid: uid_t = getuid()) -> String {
        "/var/run/clash-verge-service/users/\(uid)/verge-mihomo.sock"
    }
}

// MARK: - Access Mode & Core Down Action

public enum AccessMode: String, Codable, CaseIterable, Sendable {
    case flClashController = "flclash_controller"
    case vergeController = "verge_controller"
    case standaloneCore = "standalone_core"

    public var displayName: String {
        switch self {
        case .flClashController: return "FlClash 控制接口"
        case .vergeController: return "Clash Verge Rev 控制接口"
        case .standaloneCore: return "独立 Mihomo 内核（预留）"
        }
    }

    public var isImplemented: Bool {
        self != .standaloneCore
    }
}

/// 保护失效处理策略（R2 / K5：彻底移除遗留 quit 与 freeze，解码旧值自动迁移至 blockNetwork）
public enum CoreDownAction: String, Codable, CaseIterable, Sendable {
    case blockNetwork = "block_network"
    case disconnectOnly = "disconnect_only"

    public var displayName: String {
        switch self {
        case .blockNetwork: return "守护断网保护（推荐）"
        case .disconnectOnly: return "仅断开连接（保护较弱）"
        }
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        let raw = try container.decode(String.self)
        switch raw {
        case CoreDownAction.disconnectOnly.rawValue:
            self = .disconnectOnly
        case CoreDownAction.blockNetwork.rawValue, "quit", "freeze":
            self = .blockNetwork
        default:
            self = .blockNetwork
        }
    }
}

// MARK: - Managed App (围栏内应用)

public struct ManagedApp: Identifiable, Codable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var bundleID: String
    public var bundlePath: String
    public var extraPaths: [String]
    public var enabled: Bool
    public var blockNetwork: Bool
    public var createdAt: Date

    public init(
        id: String = UUID().uuidString,
        name: String,
        bundleID: String,
        bundlePath: String,
        extraPaths: [String] = [],
        enabled: Bool = true,
        blockNetwork: Bool = true,
        createdAt: Date = Date()
    ) {
        self.id = id
        self.name = name
        self.bundleID = bundleID
        self.bundlePath = AppPathMatcher.normalizePath(bundlePath)
        self.extraPaths = extraPaths.map { AppPathMatcher.normalizePath($0) }.filter { !$0.isEmpty }
        self.enabled = enabled
        self.blockNetwork = blockNetwork
        self.createdAt = createdAt
    }

    public var allMatchPaths: [String] {
        var result = [bundlePath]
        for path in extraPaths where !path.isEmpty && !result.contains(path) {
            result.append(path)
        }
        return result
    }
}

// MARK: - Settings

/// 核心设置（clashSecret 不落盘到 SQLite，由客户端配置动态读取或手动存 Keychain）
public struct AppSettings: Codable, Equatable, Sendable {
    public var accessMode: AccessMode
    public var clashAPIURL: String
    public var ruleProviderName: String
    public var ruleProviderPath: String
    public var blockRuleProviderName: String
    public var blockRuleProviderPath: String
    public var wgOutboundName: String
    public var expectedEgressIP: String
    public var onCoreDown: CoreDownAction
    public var allowLAN: Bool
    public var masterEnabled: Bool
    public var blockAllManaged: Bool
    public var launchAtLogin: Bool
    public var onboardingCompleted: Bool

    public init(
        accessMode: AccessMode = .flClashController,
        clashAPIURL: String = "http://127.0.0.1:9090",
        ruleProviderName: String = "managed-apps",
        ruleProviderPath: String = "",
        blockRuleProviderName: String = "managed-apps-block",
        blockRuleProviderPath: String = "",
        wgOutboundName: String = "",
        expectedEgressIP: String = "",
        onCoreDown: CoreDownAction = .blockNetwork,
        allowLAN: Bool = false,
        masterEnabled: Bool = true,
        blockAllManaged: Bool = false,
        launchAtLogin: Bool = false,
        onboardingCompleted: Bool = false
    ) {
        self.accessMode = accessMode
        self.clashAPIURL = clashAPIURL
        self.ruleProviderName = ruleProviderName
        self.ruleProviderPath = ruleProviderPath
        self.blockRuleProviderName = blockRuleProviderName
        self.blockRuleProviderPath = blockRuleProviderPath
        self.wgOutboundName = wgOutboundName
        self.expectedEgressIP = expectedEgressIP
        self.onCoreDown = onCoreDown
        self.allowLAN = allowLAN
        self.masterEnabled = masterEnabled
        self.blockAllManaged = blockAllManaged
        self.launchAtLogin = launchAtLogin
        self.onboardingCompleted = onboardingCompleted
    }

    /// 专属线路开关（lineEnabled = !blockAllManaged）
    public var lineEnabled: Bool {
        get { !blockAllManaged }
        set { blockAllManaged = !newValue }
    }

    public var hasConfiguredOutbound: Bool {
        !wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }
}

// MARK: - Traffic & Alerts

public enum StatsRange: String, CaseIterable, Sendable {
    case today = "今日"
    case last7Days = "近 7 天"
    case last30Days = "近 30 天"

    public var dayCount: Int {
        switch self {
        case .today: return 1
        case .last7Days: return 7
        case .last30Days: return 30
        }
    }
}

public struct TrafficBucket: Codable, Equatable, Sendable {
    public var appID: String
    public var hourTimestamp: Int64
    public var upBytes: Int64
    public var downBytes: Int64
    public var connCount: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var offRouteConn: Int64

    public init(
        appID: String,
        hourTimestamp: Int64,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        connCount: Int64 = 0,
        viaWGUp: Int64 = 0,
        viaWGDown: Int64 = 0,
        offRouteConn: Int64 = 0
    ) {
        self.appID = appID
        self.hourTimestamp = hourTimestamp
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.connCount = connCount
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.offRouteConn = offRouteConn
    }

    public var totalBytes: Int64 { upBytes + downBytes }
}

public struct TrafficDailyBucket: Codable, Equatable, Sendable {
    public var appID: String
    public var day: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var connCount: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var offRouteConn: Int64

    public init(
        appID: String,
        day: String,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        connCount: Int64 = 0,
        viaWGUp: Int64 = 0,
        viaWGDown: Int64 = 0,
        offRouteConn: Int64 = 0
    ) {
        self.appID = appID
        self.day = day
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.connCount = connCount
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.offRouteConn = offRouteConn
    }

    public var totalBytes: Int64 { upBytes + downBytes }
}

public struct HostStat: Identifiable, Codable, Equatable, Sendable {
    public var id: String { "\(appID)|\(day)|\(host)" }
    public var appID: String
    public var day: String
    public var host: String
    public var upBytes: Int64
    public var downBytes: Int64

    public init(appID: String, day: String, host: String, upBytes: Int64 = 0, downBytes: Int64 = 0) {
        self.appID = appID
        self.day = day
        self.host = host
        self.upBytes = upBytes
        self.downBytes = downBytes
    }

    public var totalBytes: Int64 { upBytes + downBytes }
}

public struct TrafficSummary: Codable, Equatable, Sendable {
    public var appID: String?
    public var upBytes: Int64
    public var downBytes: Int64
    public var connCount: Int64
    public var viaWGUp: Int64
    public var viaWGDown: Int64
    public var offRouteConn: Int64

    public init(
        appID: String? = nil,
        upBytes: Int64 = 0,
        downBytes: Int64 = 0,
        connCount: Int64 = 0,
        viaWGUp: Int64 = 0,
        viaWGDown: Int64 = 0,
        offRouteConn: Int64 = 0
    ) {
        self.appID = appID
        self.upBytes = upBytes
        self.downBytes = downBytes
        self.connCount = connCount
        self.viaWGUp = viaWGUp
        self.viaWGDown = viaWGDown
        self.offRouteConn = offRouteConn
    }

    public var totalBytes: Int64 { upBytes + downBytes }
}

public enum AlertType: String, Codable, CaseIterable, Sendable {
    case offRoute = "off_route"
    case coreDown = "core_down"
    case ruleMissing = "rule_missing"
    case tunOff = "tun_off"
    case egressMismatch = "egress_mismatch"
    case bypassSuspected = "bypass_suspected"
    case outboundFallback = "outbound_fallback"
    case ipv6Enabled = "ipv6_enabled"
    case dnsLeakRisk = "dns_leak_risk"

    public var displayName: String {
        switch self {
        case .offRoute: return "出站偏离"
        case .coreDown: return "内核失联"
        case .ruleMissing: return "规则缺失"
        case .tunOff: return "TUN 未启用"
        case .egressMismatch: return "出口 IP 不符"
        case .bypassSuspected: return "疑似旁路直连"
        case .outboundFallback: return "出站存在回退风险"
        case .ipv6Enabled: return "IPv6 未关闭"
        case .dnsLeakRisk: return "DNS 泄漏风险"
        }
    }
}

public struct AlertRecord: Identifiable, Codable, Equatable, Sendable {
    public var id: Int64
    public var timestamp: Date
    public var appID: String?
    public var type: AlertType
    public var detail: String

    public init(id: Int64 = 0, timestamp: Date = Date(), appID: String? = nil, type: AlertType, detail: String) {
        self.id = id
        self.timestamp = timestamp
        self.appID = appID
        self.type = type
        self.detail = detail
    }
}

// MARK: - Protection, Health & Verification

/// 围栏化应用状态徽章（M3.8：无「已冻结」）
public enum AppProtectionBadge: String, Codable, Equatable, Sendable {
    case routed = "专线通行"
    case fencedBlocked = "围栏封闭"
    case outsideFence = "已移出围栏"
    case lineAnomaly = "线路异常"
}

/// 出站节点合规性校验（K5：仅允许非策略组的 WireGuard 叶子节点）
public enum OutboundSafetyStatus: Equatable, Sendable {
    case validWireGuardLeaf
    case notConfigured
    case missing(name: String)
    case strategyGroup(name: String, type: String)
    case nonWireGuard(name: String, type: String)

    public var isValid: Bool {
        if case .validWireGuardLeaf = self { return true }
        return false
    }

    public var summary: String {
        switch self {
        case .validWireGuardLeaf:
            return "WireGuard 叶子节点（合规）"
        case .notConfigured:
            return "尚未指定专属 WireGuard 出站"
        case .missing(let name):
            return "找不到出站节点：\(name)"
        case .strategyGroup(let name, let type):
            return "出站 \(name) 为可回退策略组（\(type)），禁止使用"
        case .nonWireGuard(let name, let type):
            return "出站 \(name) 类型为 \(type)，非 WireGuard 叶子节点，禁止使用"
        }
    }
}

public struct RuleOrderValidation: Equatable, Sendable {
    public var isValid: Bool
    public var blockRuleIndex: Int?
    public var managedRuleIndex: Int?
    public var issues: [String]

    public init(isValid: Bool, blockRuleIndex: Int? = nil, managedRuleIndex: Int? = nil, issues: [String] = []) {
        self.isValid = isValid
        self.blockRuleIndex = blockRuleIndex
        self.managedRuleIndex = managedRuleIndex
        self.issues = issues
    }
}

public struct HealthStatus: Equatable, Sendable {
    public var coreReachable: Bool
    public var tunConfigEnabled: Bool
    public var tunInterfaceActive: Bool
    public var tunAddresses: [String]
    public var mode: String
    public var rulesValid: Bool
    public var ruleValidationIssues: [String]
    public var ipv6Enabled: Bool
    public var dnsRespectRules: Bool
    public var dnsIPv6Enabled: Bool
    public var findProcessMode: String
    public var outboundSafety: OutboundSafetyStatus
    public var outboundDelayMs: Int?
    public var outboundDelayError: String?
    public var checkedAt: Date

    public init(
        coreReachable: Bool = false,
        tunConfigEnabled: Bool = false,
        tunInterfaceActive: Bool = false,
        tunAddresses: [String] = [],
        mode: String = "",
        rulesValid: Bool = false,
        ruleValidationIssues: [String] = [],
        ipv6Enabled: Bool = false,
        dnsRespectRules: Bool = false,
        dnsIPv6Enabled: Bool = false,
        findProcessMode: String = "",
        outboundSafety: OutboundSafetyStatus = .notConfigured,
        outboundDelayMs: Int? = nil,
        outboundDelayError: String? = nil,
        checkedAt: Date = Date()
    ) {
        self.coreReachable = coreReachable
        self.tunConfigEnabled = tunConfigEnabled
        self.tunInterfaceActive = tunInterfaceActive
        self.tunAddresses = tunAddresses
        self.mode = mode
        self.rulesValid = rulesValid
        self.ruleValidationIssues = ruleValidationIssues
        self.ipv6Enabled = ipv6Enabled
        self.dnsRespectRules = dnsRespectRules
        self.dnsIPv6Enabled = dnsIPv6Enabled
        self.findProcessMode = findProcessMode
        self.outboundSafety = outboundSafety
        self.outboundDelayMs = outboundDelayMs
        self.outboundDelayError = outboundDelayError
        self.checkedAt = checkedAt
    }

    public var isRuleMode: Bool {
        mode.lowercased() == "rule"
    }

    public var isVPNActive: Bool {
        coreReachable && tunInterfaceActive
    }

    public var isFullyProtected: Bool {
        coreReachable && tunInterfaceActive && isRuleMode && rulesValid && outboundSafety.isValid
    }
}

public enum ProtectionState: Equatable, Sendable {
    case normal
    case paused
    case lineManuallyClosed
    case lineDownBlocked(reason: String)
    case vpnOfflineGuardianBlocking(summary: String)
    case vpnActiveRulesInvalid(reasons: [String], guardianBlocking: Bool)
    case protectionFailed(reasons: [String])
}

public enum StatusLightColor: String, Equatable, Sendable {
    case green
    case purple
    case yellow
    case red
}

public struct LiveConnection: Identifiable, Equatable, Sendable {
    public var id: String
    public var appID: String?
    public var host: String
    public var destinationIP: String
    public var destinationPort: String
    public var network: String
    public var processPath: String
    public var processName: String
    public var chains: [String]
    public var terminalOutbound: String
    public var uploadBytes: Int64
    public var downloadBytes: Int64
    public var rule: String
    public var isOffRoute: Bool
    public var start: Date?

    public init(
        id: String,
        appID: String? = nil,
        host: String,
        destinationIP: String = "",
        destinationPort: String = "",
        network: String = "",
        processPath: String = "",
        processName: String = "",
        chains: [String] = [],
        terminalOutbound: String = "",
        uploadBytes: Int64 = 0,
        downloadBytes: Int64 = 0,
        rule: String = "",
        isOffRoute: Bool = false,
        start: Date? = nil
    ) {
        self.id = id
        self.appID = appID
        self.host = host
        self.destinationIP = destinationIP
        self.destinationPort = destinationPort
        self.network = network
        self.processPath = processPath
        self.processName = processName
        self.chains = chains
        self.terminalOutbound = terminalOutbound
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.rule = rule
        self.isOffRoute = isOffRoute
        self.start = start
    }
}

public struct EgressProbeResult: Equatable, Sendable {
    public var ip: String?
    public var endpoint: String
    public var matchesExpected: Bool
    public var latencyMs: Int
    public var error: String?
    public var checkedAt: Date

    public init(
        ip: String?,
        endpoint: String = "",
        matchesExpected: Bool,
        latencyMs: Int = 0,
        error: String? = nil,
        checkedAt: Date = Date()
    ) {
        self.ip = ip
        self.endpoint = endpoint
        self.matchesExpected = matchesExpected
        self.latencyMs = latencyMs
        self.error = error
        self.checkedAt = checkedAt
    }
}

public struct BypassFinding: Identifiable, Equatable, Sendable {
    public var id: String { "\(appID)|\(pid)|\(localAddress)|\(remoteAddress)|\(protocolName)" }
    public var appID: String
    public var appName: String
    public var pid: Int32
    public var processName: String
    public var localAddress: String
    public var remoteAddress: String
    public var protocolName: String
    public var detectedAt: Date

    public init(
        appID: String,
        appName: String,
        pid: Int32,
        processName: String,
        localAddress: String,
        remoteAddress: String,
        protocolName: String,
        detectedAt: Date = Date()
    ) {
        self.appID = appID
        self.appName = appName
        self.pid = pid
        self.processName = processName
        self.localAddress = localAddress
        self.remoteAddress = remoteAddress
        self.protocolName = protocolName
        self.detectedAt = detectedAt
    }
}
