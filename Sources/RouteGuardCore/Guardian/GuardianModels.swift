import Foundation

// MARK: - Guardian State & Config

public enum GuardianState: String, Codable, Equatable, Sendable {
    case paused
    case yieldedToVPN
    case blocking
}

public struct GuardianAppEntry: Codable, Equatable, Hashable, Sendable {
    public var id: String
    public var name: String
    public var bundlePath: String
    public var extraPaths: [String]
    public var enabled: Bool

    public init(
        id: String,
        name: String,
        bundlePath: String,
        extraPaths: [String] = [],
        enabled: Bool = true
    ) {
        self.id = id
        self.name = name
        self.bundlePath = bundlePath
        self.extraPaths = extraPaths
        self.enabled = enabled
    }

    public init(from app: ManagedApp) {
        self.id = app.id
        self.name = app.name
        self.bundlePath = app.bundlePath
        self.extraPaths = app.extraPaths
        self.enabled = app.enabled
    }
}

public struct GuardianConfig: Codable, Equatable, Sendable {
    public var masterEnabled: Bool
    public var allowLAN: Bool
    public var apps: [GuardianAppEntry]
    public var vpnHealthy: Bool
    public var clashAPIURL: String
    public var expectedRuleProvidersHealthy: Bool
    public var flushDNSNonce: Int
    public var transitionBlocking: Bool

    private enum CodingKeys: String, CodingKey {
        case masterEnabled
        case allowLAN
        case apps
        case vpnHealthy
        case clashAPIURL
        case expectedRuleProvidersHealthy
        case flushDNSNonce
        case transitionBlocking
    }

    public init(
        masterEnabled: Bool = true,
        allowLAN: Bool = false,
        apps: [GuardianAppEntry] = [],
        vpnHealthy: Bool = false,
        clashAPIURL: String = "",
        expectedRuleProvidersHealthy: Bool = false,
        flushDNSNonce: Int = 0,
        transitionBlocking: Bool = false
    ) {
        self.masterEnabled = masterEnabled
        self.allowLAN = allowLAN
        self.apps = apps
        self.vpnHealthy = vpnHealthy
        self.clashAPIURL = clashAPIURL
        self.expectedRuleProvidersHealthy = expectedRuleProvidersHealthy
        self.flushDNSNonce = flushDNSNonce
        self.transitionBlocking = transitionBlocking
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.masterEnabled = try container.decode(Bool.self, forKey: .masterEnabled)
        self.allowLAN = try container.decode(Bool.self, forKey: .allowLAN)
        self.apps = try container.decode([GuardianAppEntry].self, forKey: .apps)
        self.vpnHealthy = try container.decode(Bool.self, forKey: .vpnHealthy)
        self.clashAPIURL = try container.decode(String.self, forKey: .clashAPIURL)
        self.expectedRuleProvidersHealthy = try container.decode(Bool.self, forKey: .expectedRuleProvidersHealthy)
        self.flushDNSNonce = try container.decode(Int.self, forKey: .flushDNSNonce)
        self.transitionBlocking = try container.decodeIfPresent(Bool.self, forKey: .transitionBlocking) ?? false
    }

    /// IPC 边界配置消毒：剔除换行、空字节、非绝对路径、以及系统/Clash 受保护路径
    public func sanitized() -> GuardianConfig {
        func cleanString(_ value: String) -> String {
            value
                .replacingOccurrences(of: "\0", with: "")
                .replacingOccurrences(of: "\r", with: "")
                .replacingOccurrences(of: "\n", with: "")
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }

        func validPath(_ raw: String) -> String? {
            guard !raw.contains("\0"), !raw.contains("\r"), !raw.contains("\n") else { return nil }
            let normalized = AppPathMatcher.normalizePath(raw)
            guard normalized.hasPrefix("/"), normalized.count > 1 else { return nil }
            guard !AppPathMatcher.isProtectedSystemOrClashPath(normalized) else { return nil }
            return normalized
        }

        let sanitizedApps: [GuardianAppEntry] = apps.compactMap { entry in
            guard let cleanBundle = validPath(entry.bundlePath) else { return nil }
            let cleanExtras = entry.extraPaths.compactMap { validPath($0) }
            let cleanID = cleanString(entry.id)
            let cleanName = cleanString(entry.name)
            guard !cleanID.isEmpty, !cleanName.isEmpty else { return nil }
            return GuardianAppEntry(
                id: cleanID,
                name: cleanName,
                bundlePath: cleanBundle,
                extraPaths: Array(Set(cleanExtras)).sorted(),
                enabled: entry.enabled
            )
        }

        let cleanAPI = cleanString(clashAPIURL)
        let validatedAPI: String
        if cleanAPI.isEmpty {
            validatedAPI = ""
        } else if (try? ClashEndpoint.parse(cleanAPI)) != nil {
            validatedAPI = cleanAPI
        } else {
            validatedAPI = ""
        }

        return GuardianConfig(
            masterEnabled: masterEnabled,
            allowLAN: allowLAN,
            apps: sanitizedApps,
            vpnHealthy: vpnHealthy,
            clashAPIURL: validatedAPI,
            expectedRuleProvidersHealthy: expectedRuleProvidersHealthy,
            flushDNSNonce: max(0, flushDNSNonce),
            transitionBlocking: transitionBlocking
        )
    }

    public var enabledApps: [GuardianAppEntry] {
        apps.filter { $0.enabled }
    }
}

public struct GuardianStatus: Codable, Equatable, Sendable {
    public var state: GuardianState
    public var daemonPID: Int32
    public var mihomoPID: Int32?
    public var mihomoRunning: Bool
    public var routesInstalled: Bool
    public var ipv6RoutesInstalled: Bool
    public var tunActive: Bool
    public var binaryVersion: String
    public var lastError: String?
    public var updatedAt: Date

    public init(
        state: GuardianState = .paused,
        daemonPID: Int32 = 0,
        mihomoPID: Int32? = nil,
        mihomoRunning: Bool = false,
        routesInstalled: Bool = false,
        ipv6RoutesInstalled: Bool = false,
        tunActive: Bool = false,
        binaryVersion: String = RouteGuardPaths.daemonBinaryVersion,
        lastError: String? = nil,
        updatedAt: Date = Date()
    ) {
        self.state = state
        self.daemonPID = daemonPID
        self.mihomoPID = mihomoPID
        self.mihomoRunning = mihomoRunning
        self.routesInstalled = routesInstalled
        self.ipv6RoutesInstalled = ipv6RoutesInstalled
        self.tunActive = tunActive
        self.binaryVersion = binaryVersion
        self.lastError = lastError
        self.updatedAt = updatedAt
    }
}

// MARK: - IPC Protocol

public enum GuardianIPCCommand: Codable, Equatable, Sendable {
    case syncConfig(GuardianConfig)
    case status
    case flushDNS
    case shutdown
}

public struct GuardianIPCRequest: Codable, Equatable, Sendable {
    public var requestID: String
    public var command: GuardianIPCCommand

    public init(requestID: String = UUID().uuidString, command: GuardianIPCCommand) {
        self.requestID = requestID
        self.command = command
    }
}

public struct GuardianIPCResponse: Codable, Equatable, Sendable {
    public var requestID: String
    public var ok: Bool
    public var status: GuardianStatus?
    public var error: String?

    public init(requestID: String, ok: Bool, status: GuardianStatus? = nil, error: String? = nil) {
        self.requestID = requestID
        self.ok = ok
        self.status = status
        self.error = error
    }
}

// MARK: - Non-Conflicting Split Override Route Table

public enum GuardianRouteTable {
    public static let guardianTUNIPv4Address = "198.20.0.1"
    public static let guardianTUNIPv4CIDR = "198.20.0.1/30"
    public static let guardianTUNIPv6Address = "fdfe:dcba:9877::1"
    public static let guardianTUNIPv6CIDR = "fdfe:dcba:9877::1/126"
    public static let guardianFakeIPRange = "198.20.0.1/16"
    public static let clashFakeIPRejectCIDR = "198.18.0.0/15"
    public static let guardianControllerHost = "127.0.0.1"
    public static let guardianControllerPort = 19099

    /// 严格比 Clash/Mihomo auto-route（1/8, 2/7, 4/6, 8/5, 16/4, 32/3, 64/2, 128/1）多 1 bit 的拆分覆盖路由；
    /// 绝不包含 0.0.0.0/1 或 0.0.0.0/8（保留 DHCP / en0）、127.0.0.0/8、组播及默认路由。
    public static let ipv4OverrideCIDRs: [String] = [
        // 1.0.0.0/8 -> /9
        "1.0.0.0/9", "1.128.0.0/9",
        // 2.0.0.0/7 -> /8
        "2.0.0.0/8", "3.0.0.0/8",
        // 4.0.0.0/6 -> /7
        "4.0.0.0/7", "6.0.0.0/7",
        // 8.0.0.0/5 -> /6 (excluding 10.0.0.0/8 handled by higher-specificity LAN route if needed, kept split cleanly)
        "8.0.0.0/7", "11.0.0.0/8", "12.0.0.0/6",
        // 16.0.0.0/4 -> /5
        "16.0.0.0/5", "24.0.0.0/5",
        // 32.0.0.0/3 -> /4
        "32.0.0.0/4", "48.0.0.0/4",
        // 64.0.0.0/2 -> /3 & split 96..126 to strictly exclude 127.0.0.0/8 (loopback)
        "64.0.0.0/3",
        "96.0.0.0/4", "112.0.0.0/5", "120.0.0.0/6", "124.0.0.0/7", "126.0.0.0/8",
        // 128.0.0.0/1 -> /2 (128/2 and 192/2; excludes multicast >= 224/4 via more specific blocks)
        "128.0.0.0/2",
        "192.0.0.0/3"
    ]

    /// 仅在宿主机存在非 TUN IPv6 默认路由时安装的严格 +1 bit IPv6 覆盖路由（相对 Clash ::/1, 8000::/1）
    public static let ipv6OverrideCIDRs: [String] = [
        "::/2",
        "4000::/2",
        "8000::/2",
        "c000::/2"
    ]

    /// 守护 TUN 自用地址集合（用于 BypassInspector 排除守护自用 utun）
    public static let guardianSelfTUNIPs: Set<String> = [
        guardianTUNIPv4Address,
        guardianTUNIPv6Address
    ]

    /// 允许通过守护的 Clash / Verge 进程名
    public static let allowedClashProcessNames: [String] = [
        "verge-mihomo",
        "verge-mihomo-alpha",
        "clash-verge",
        "Clash Verge",
        "FlClashCore",
        "FlClash"
    ]

    /// 允许通过守护的 Clash / Verge 路径前缀
    public static let allowedClashPathPrefixes: [String] = [
        "/Applications/FlClash.app",
        "/Applications/Clash Verge.app",
        "/Applications/Clash Verge Rev.app",
        "/Library/Application Support/io.github.clash-verge-rev.clash-verge-rev",
        "/Library/Application Support/clash-verge-service",
        "/Library/PrivilegedHelperTools/clash-verge-service",
        "/Library/PrivilegedHelperTools/io.github.clash-verge-rev.clash-verge-rev.service.bundle"
    ]
}
