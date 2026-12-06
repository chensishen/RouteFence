import Foundation

/// 自动探测本机 FlClash 与 Clash Verge Rev 的控制接口地址与密钥
/// - FlClash: `~/Library/Application Support/com.follow.clash/config.yaml`
/// - Clash Verge Rev: 优先 Service Mode Unix Socket，其次 Sidecar loopback HTTP (`clash-verge.yaml` / `verge.yaml`)
public struct ClashConfigDiscovery: Sendable {
    public let flClashDirectory: URL
    public let clashVergeDirectory: URL
    public let clashVergeServiceSocketPath: String

    public init(
        flClashDir: URL = RouteGuardPaths.flClashConfigDirectory,
        vergeDir: URL = RouteGuardPaths.clashVergeConfigDirectory,
        serviceSocketPath: String = RouteGuardPaths.clashVergeServiceSocketPath()
    ) {
        self.flClashDirectory = flClashDir
        self.clashVergeDirectory = vergeDir
        self.clashVergeServiceSocketPath = serviceSocketPath
    }

    /// 发现所有本机已配置的 Clash 客户端
    public func discoverAll() -> [ClashDiscoveryResult] {
        var results: [ClashDiscoveryResult] = []
        let fl = discoverFlClash()
        let verge = discoverClashVerge()
        var detected: [AccessMode] = []
        if fl != nil { detected.append(.flClashController) }
        if verge != nil { detected.append(.vergeController) }

        if var flResult = fl {
            flResult.detectedClients = detected
            results.append(flResult)
        }
        if var vergeResult = verge {
            vergeResult.detectedClients = detected
            results.append(vergeResult)
        }
        return results
    }

    /// 按偏好顺序自动发现单个客户端（优先运行中的客户端，其次 Clash Verge Service Mode，再其次首个可用客户端）
    public func discover(preferredMode: AccessMode? = nil, runningClients: Set<AccessMode> = []) -> ClashDiscoveryResult? {
        let all = discoverAll()
        guard !all.isEmpty else { return nil }
        if let preferredMode, let matched = all.first(where: { $0.accessMode == preferredMode }) {
            return matched
        }
        if !runningClients.isEmpty {
            if let runningVergeService = all.first(where: { runningClients.contains($0.accessMode) && $0.isServiceMode }) {
                return runningVergeService
            }
            if let runningAny = all.first(where: { runningClients.contains($0.accessMode) }) {
                return runningAny
            }
        }
        if let serviceVerge = all.first(where: { $0.accessMode == .vergeController && $0.isServiceMode }) {
            return serviceVerge
        }
        return all.first
    }

    /// 探测 FlClash 配置
    public func discoverFlClash() -> ClashDiscoveryResult? {
        let fm = FileManager.default
        let configURL = flClashDirectory.appendingPathComponent("config.yaml")
        guard fm.fileExists(atPath: configURL.path),
              let content = try? String(contentsOf: configURL, encoding: .utf8) else {
            return nil
        }

        let rawController = Self.parseTopLevelYAMLValue(forKey: "external-controller", in: content)
        let rawUnix = Self.parseTopLevelYAMLValue(forKey: "external-controller-unix", in: content)
        let secret = Self.parseTopLevelYAMLValue(forKey: "secret", in: content) ?? ""

        let apiURL: String
        if let unixPath = rawUnix, !unixPath.isEmpty, fm.fileExists(atPath: unixPath) {
            apiURL = unixPath.hasPrefix("unix://") ? unixPath : "unix://\(unixPath)"
        } else if let rawController, !rawController.isEmpty {
            let normalized = Self.normalizeControllerAddress(rawController)
            guard (try? ClashEndpoint.parse(normalized)) != nil else {
                return nil
            }
            apiURL = normalized
        } else {
            apiURL = "http://127.0.0.1:9090"
        }

        let activeProfile = findFlClashActiveProfile()

        return ClashDiscoveryResult(
            accessMode: .flClashController,
            apiURL: apiURL,
            secret: secret,
            configPath: configURL.path,
            activeProfilePath: activeProfile,
            isServiceMode: false,
            detectedClients: [.flClashController]
        )
    }

    /// 探测 Clash Verge Rev 配置：优先 Service Mode Unix Socket，其次 Sidecar Unix Socket / loopback HTTP
    public func discoverClashVerge() -> ClashDiscoveryResult? {
        discoverClashVergeCandidates().first
    }

    /// 返回指定客户端接入模式的全部合法候选控制端点（按活跃度与优先级排序，用于同客户端内无缝重连而不误切其他客户端）
    public func discoverCandidates(for accessMode: AccessMode) -> [ClashDiscoveryResult] {
        switch accessMode {
        case .flClashController:
            return discoverFlClashCandidates()
        case .vergeController:
            return discoverClashVergeCandidates()
        case .standaloneCore:
            return []
        }
    }

    private func discoverFlClashCandidates() -> [ClashDiscoveryResult] {
        let fm = FileManager.default
        let configURL = flClashDirectory.appendingPathComponent("config.yaml")
        guard fm.fileExists(atPath: configURL.path),
              let content = try? String(contentsOf: configURL, encoding: .utf8) else {
            return []
        }

        let rawController = Self.parseTopLevelYAMLValue(forKey: "external-controller", in: content)
        let rawUnix = Self.parseTopLevelYAMLValue(forKey: "external-controller-unix", in: content)
        let secret = Self.parseTopLevelYAMLValue(forKey: "secret", in: content) ?? ""
        let activeProfile = findFlClashActiveProfile()

        var urls: [String] = []
        if let unixPath = rawUnix, !unixPath.isEmpty {
            let normalizedUnix = Self.normalizeControllerAddress(unixPath)
            let socketFilePath = normalizedUnix.hasPrefix("unix://")
                ? String(normalizedUnix.dropFirst("unix://".count))
                : normalizedUnix
            if fm.fileExists(atPath: socketFilePath), (try? ClashEndpoint.parse(normalizedUnix)) != nil {
                urls.append(normalizedUnix)
            }
        }
        if let rawController, !rawController.isEmpty {
            let normalized = Self.normalizeControllerAddress(rawController)
            if (try? ClashEndpoint.parse(normalized)) != nil {
                urls.append(normalized)
            } else if urls.isEmpty {
                return []
            }
        }
        if urls.isEmpty {
            urls.append("http://127.0.0.1:9090")
        }

        var seen = Set<String>()
        return urls.compactMap { apiURL in
            guard seen.insert(apiURL).inserted else { return nil }
            return ClashDiscoveryResult(
                accessMode: .flClashController,
                apiURL: apiURL,
                secret: secret,
                configPath: configURL.path,
                activeProfilePath: activeProfile,
                isServiceMode: false,
                detectedClients: [.flClashController]
            )
        }
    }

    private func discoverClashVergeCandidates() -> [ClashDiscoveryResult] {
        let fm = FileManager.default
        let runtimeConfigURL = clashVergeDirectory.appendingPathComponent("clash-verge.yaml")
        let vergeConfigURL = clashVergeDirectory.appendingPathComponent("verge.yaml")
        let fallbackConfigURL = clashVergeDirectory.appendingPathComponent("config.yaml")

        let runtimeYAML = try? String(contentsOf: runtimeConfigURL, encoding: .utf8)
        let vergeYAML = try? String(contentsOf: vergeConfigURL, encoding: .utf8)
        let fallbackYAML = try? String(contentsOf: fallbackConfigURL, encoding: .utf8)

        let serviceSocketExists = !clashVergeServiceSocketPath.isEmpty
            && fm.fileExists(atPath: clashVergeServiceSocketPath)

        // 若目录既不存在核心配置，也没有 Service Socket，则视为未安装
        guard serviceSocketExists || runtimeYAML != nil || vergeYAML != nil || fallbackYAML != nil else {
            return []
        }

        let secret = Self.firstNonNil([
            runtimeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "secret", in: $0) },
            vergeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "secret", in: $0) },
            vergeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "clash_secret", in: $0) },
            fallbackYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "secret", in: $0) }
        ]) ?? ""

        let configPath: String
        if fm.fileExists(atPath: runtimeConfigURL.path) {
            configPath = runtimeConfigURL.path
        } else if fm.fileExists(atPath: vergeConfigURL.path) {
            configPath = vergeConfigURL.path
        } else {
            configPath = runtimeConfigURL.path
        }

        let activeProfile = findClashVergeActiveProfile()

        var candidates: [ClashDiscoveryResult] = []
        var seenURLs = Set<String>()

        func appendCandidate(apiURL: String, isServiceMode: Bool) {
            guard !apiURL.isEmpty,
                  (try? ClashEndpoint.parse(apiURL)) != nil,
                  seenURLs.insert(apiURL).inserted else {
                return
            }
            candidates.append(
                ClashDiscoveryResult(
                    accessMode: .vergeController,
                    apiURL: apiURL,
                    secret: secret,
                    configPath: configPath,
                    activeProfilePath: activeProfile,
                    isServiceMode: isServiceMode,
                    detectedClients: [.vergeController]
                )
            )
        }

        // 1. Service Mode Unix Socket（存在时最高优先级）
        if serviceSocketExists {
            let socketEndpoint = clashVergeServiceSocketPath.hasPrefix("unix://")
                ? clashVergeServiceSocketPath
                : "unix://\(clashVergeServiceSocketPath)"
            appendCandidate(apiURL: socketEndpoint, isServiceMode: true)
        }

        // 2. Sidecar Unix Socket（clash-verge.yaml / verge.yaml / config.yaml 中的 external-controller-unix）
        let rawUnix = Self.firstNonNil([
            runtimeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller-unix", in: $0) },
            vergeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller-unix", in: $0) },
            fallbackYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller-unix", in: $0) }
        ])
        let normalizedUnix: String?
        let sidecarSocketExists: Bool
        if let rawUnix, !rawUnix.isEmpty {
            let norm = Self.normalizeControllerAddress(rawUnix)
            let socketFilePath = norm.hasPrefix("unix://")
                ? String(norm.dropFirst("unix://".count))
                : norm
            normalizedUnix = norm
            sidecarSocketExists = fm.fileExists(atPath: socketFilePath)
        } else {
            normalizedUnix = nil
            sidecarSocketExists = false
        }

        if let normalizedUnix, sidecarSocketExists {
            appendCandidate(apiURL: normalizedUnix, isServiceMode: false)
        }

        // 3. HTTP external-controller：尊重 clash-verge.yaml 中显式置空（`external-controller: ''`）与 verge.yaml 中 `enable_external_controller: false`，
        //    避免在 Clash Verge 2.5.x 默认关闭 TCP 控制口时误回退到陈旧 config.yaml 的 127.0.0.1:9097
        let runtimeControllerValue = runtimeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller", in: $0) }
        let vergeTCPDisabled = vergeYAML
            .flatMap { Self.parseTopLevelYAMLValue(forKey: "enable_external_controller", in: $0) }
            .flatMap { Self.parseYAMLBool($0) } == false

        let activeRawController: String?
        if let runtimeControllerValue {
            // clash-verge.yaml 显式存在 external-controller 键：非空即生效，显式置空则不回退到旧 config.yaml
            activeRawController = runtimeControllerValue.isEmpty ? nil : runtimeControllerValue
        } else if vergeTCPDisabled {
            activeRawController = nil
        } else {
            activeRawController = Self.firstNonNil([
                vergeYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller", in: $0) },
                fallbackYAML.flatMap { Self.parseTopLevelYAMLValue(forKey: "external-controller", in: $0) }
            ])
        }

        if let activeRawController, !activeRawController.isEmpty {
            let normalized = Self.normalizeControllerAddress(activeRawController)
            if (try? ClashEndpoint.parse(normalized)) != nil {
                appendCandidate(apiURL: normalized, isServiceMode: false)
            } else if candidates.isEmpty && normalizedUnix == nil {
                return []
            }
        }

        // 4. 若 Sidecar Unix Socket 已配置但当前尚未创建（Clash Verge 尚未启动或重启中），优先使用该 Unix Socket
        if let normalizedUnix, !sidecarSocketExists {
            appendCandidate(apiURL: normalizedUnix, isServiceMode: false)
        }

        // 5. 兜底回退（兼容仅有 config.yaml 或用户手动开启 TCP 控制口但尚未写入 clash-verge.yaml 的情形）
        if let fallbackController = fallbackYAML.flatMap({ Self.parseTopLevelYAMLValue(forKey: "external-controller", in: $0) }),
           !fallbackController.isEmpty {
            let normalized = Self.normalizeControllerAddress(fallbackController)
            appendCandidate(apiURL: normalized, isServiceMode: false)
        }

        if candidates.isEmpty {
            appendCandidate(apiURL: "http://127.0.0.1:9097", isServiceMode: false)
        }

        return candidates
    }

    /// 实时从客户端配置读取 API Secret（不落盘至 SQLite）
    public func readSecret(for accessMode: AccessMode) -> String {
        switch accessMode {
        case .flClashController:
            return discoverFlClash()?.secret ?? ""
        case .vergeController:
            return discoverClashVerge()?.secret ?? ""
        case .standaloneCore:
            return ""
        }
    }

    /// 当 Mihomo `/configs` 响应未携带 `dns` 对象时，回退读取本机客户端磁盘配置中的 DNS 关键项（`respect-rules`、`ipv6`）
    public func readDNSConfig(for accessMode: AccessMode) -> ClashDNSConfig? {
        switch accessMode {
        case .flClashController:
            let configURL = flClashDirectory.appendingPathComponent("config.yaml")
            guard let content = try? String(contentsOf: configURL, encoding: .utf8) else {
                return nil
            }
            return Self.parseDNSConfig(fromYAML: content, isFlatDNSConfig: false)

        case .vergeController:
            // Clash Verge 优先合并运行时 clash-verge.yaml 与独立 dns_config.yaml
            let runtimeURL = clashVergeDirectory.appendingPathComponent("clash-verge.yaml")
            let dnsFileURL = clashVergeDirectory.appendingPathComponent("dns_config.yaml")
            let runtimeDNS = (try? String(contentsOf: runtimeURL, encoding: .utf8))
                .flatMap { Self.parseDNSConfig(fromYAML: $0, isFlatDNSConfig: false) }
            let flatDNS = (try? String(contentsOf: dnsFileURL, encoding: .utf8))
                .flatMap { Self.parseDNSConfig(fromYAML: $0, isFlatDNSConfig: true) }

            if runtimeDNS == nil && flatDNS == nil {
                return nil
            }
            return ClashDNSConfig(
                enable: runtimeDNS?.enable ?? flatDNS?.enable,
                ipv6: runtimeDNS?.ipv6 ?? flatDNS?.ipv6,
                respectRules: runtimeDNS?.respectRules ?? flatDNS?.respectRules
            )

        case .standaloneCore:
            return nil
        }
    }

    /// 从 YAML 文本解析 `dns` 节（或扁平 `dns_config.yaml`）中的 `enable` / `ipv6` / `respect-rules`
    public static func parseDNSConfig(fromYAML yaml: String, isFlatDNSConfig: Bool = false) -> ClashDNSConfig? {
        let lines = yaml.components(separatedBy: .newlines).map {
            $0.hasSuffix("\r") ? String($0.dropLast()) : $0
        }

        var enable: Bool?
        var ipv6: Bool?
        var respectRules: Bool?

        // 查找顶级 `dns:` 节
        var dnsSectionStart: Int?
        for (idx, line) in lines.enumerated() {
            guard !line.isEmpty else { continue }
            if let first = line.first, first == " " || first == "\t" || first == "#" || first == "-" {
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = stripMatchingQuotes(line[..<colon].trimmingCharacters(in: .whitespaces))
            if key == "dns" {
                dnsSectionStart = idx
                break
            }
        }

        if let start = dnsSectionStart {
            var childIndent: Int?
            for idx in (start + 1)..<lines.count {
                let line = lines[idx]
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                if trimmed.isEmpty || trimmed.hasPrefix("#") {
                    continue
                }
                let indent = line.prefix(while: { $0 == " " || $0 == "\t" }).count
                if indent == 0 {
                    break
                }
                if childIndent == nil {
                    childIndent = indent
                }
                guard indent == childIndent, !trimmed.hasPrefix("-") else { continue }
                guard let colon = trimmed.firstIndex(of: ":") else { continue }
                let key = stripMatchingQuotes(trimmed[..<colon].trimmingCharacters(in: .whitespaces))
                let rawVal = String(trimmed[trimmed.index(after: colon)...])
                if let boolVal = parseYAMLBool(rawVal) {
                    switch key {
                    case "enable": enable = boolVal
                    case "ipv6": ipv6 = boolVal
                    case "respect-rules": respectRules = boolVal
                    default: break
                    }
                }
            }
        } else if isFlatDNSConfig {
            for line in lines {
                guard !line.isEmpty else { continue }
                if let first = line.first, first == " " || first == "\t" || first == "#" || first == "-" {
                    continue
                }
                guard let colon = line.firstIndex(of: ":") else { continue }
                let key = stripMatchingQuotes(line[..<colon].trimmingCharacters(in: .whitespaces))
                let rawVal = String(line[line.index(after: colon)...])
                if let boolVal = parseYAMLBool(rawVal) {
                    switch key {
                    case "enable": enable = boolVal
                    case "ipv6": ipv6 = boolVal
                    case "respect-rules": respectRules = boolVal
                    default: break
                    }
                }
            }
        }

        if enable == nil && ipv6 == nil && respectRules == nil {
            return nil
        }
        return ClashDNSConfig(enable: enable, ipv6: ipv6, respectRules: respectRules)
    }

    private static func parseYAMLBool(_ raw: String) -> Bool? {
        switch parseYAMLScalarValue(raw).lowercased() {
        case "true", "yes", "on": return true
        case "false", "no", "off": return false
        default: return nil
        }
    }

    // MARK: - YAML Parsing & Controller Normalization

    /// 从 YAML 顶层（0 缩进）提取指定标量键的值，处理单引号、双引号、无引号与行尾注释
    public static func parseTopLevelYAMLValue(forKey key: String, in yaml: String) -> String? {
        let lines = yaml.components(separatedBy: .newlines)
        for rawLine in lines {
            let line = rawLine.hasSuffix("\r") ? String(rawLine.dropLast()) : rawLine
            guard !line.isEmpty else { continue }
            // 仅匹配 0 缩进顶层键
            if let first = line.first, first == " " || first == "\t" || first == "#" || first == "-" {
                continue
            }
            guard let colonIndex = line.firstIndex(of: ":") else { continue }
            let rawKey = line[..<colonIndex].trimmingCharacters(in: .whitespaces)
            let unquotedKey = stripMatchingQuotes(rawKey)
            guard unquotedKey == key else { continue }

            let afterColon = String(line[line.index(after: colonIndex)...])
            return parseYAMLScalarValue(afterColon)
        }
        return nil
    }

    /// 解析单行 YAML 标量值（剥离引号外注释并处理单双引号转义）
    public static func parseYAMLScalarValue(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return "" }

        if trimmed.hasPrefix("'") {
            var result = ""
            var index = trimmed.index(after: trimmed.startIndex)
            while index < trimmed.endIndex {
                let ch = trimmed[index]
                if ch == "'" {
                    let next = trimmed.index(after: index)
                    if next < trimmed.endIndex && trimmed[next] == "'" {
                        result.append("'")
                        index = trimmed.index(after: next)
                        continue
                    }
                    break
                }
                result.append(ch)
                index = trimmed.index(after: index)
            }
            return result
        }

        if trimmed.hasPrefix("\"") {
            var result = ""
            var index = trimmed.index(after: trimmed.startIndex)
            var escaping = false
            while index < trimmed.endIndex {
                let ch = trimmed[index]
                if escaping {
                    switch ch {
                    case "n": result.append("\n")
                    case "r": result.append("\r")
                    case "t": result.append("\t")
                    case "\"": result.append("\"")
                    case "\\": result.append("\\")
                    default: result.append(ch)
                    }
                    escaping = false
                } else if ch == "\\" {
                    escaping = true
                } else if ch == "\"" {
                    break
                } else {
                    result.append(ch)
                }
                index = trimmed.index(after: index)
            }
            return result
        }

        // 无引号值：剥离行尾注释（前导空白 + # 或整行 #）
        var value = trimmed
        if value.hasPrefix("#") {
            return ""
        }
        if let commentRange = value.range(of: " #") ?? value.range(of: "\t#") {
            value = String(value[..<commentRange.lowerBound])
        }
        value = value.trimmingCharacters(in: .whitespaces)
        if value == "null" || value == "~" {
            return ""
        }
        return value
    }

    /// 规范化 `external-controller` 地址：将 `:9090` 简写展开为 `http://127.0.0.1:9090`
    public static func normalizeControllerAddress(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        if trimmed.hasPrefix("unix://") || trimmed.hasPrefix("/") {
            return trimmed.hasPrefix("unix://") ? trimmed : "unix://\(trimmed)"
        }
        if trimmed.hasPrefix(":") {
            let port = String(trimmed.dropFirst())
            return "http://127.0.0.1:\(port)"
        }
        if trimmed.contains("://") {
            return trimmed
        }
        return "http://\(trimmed)"
    }

    // MARK: - Validation Convenience Delegation (ClashRuleValidator)

    public static func validateEndpoint(_ raw: String) throws -> ClashEndpoint {
        try ClashEndpoint.parse(raw)
    }

    public static func validateRuleOrder(
        rules: [ClashRule],
        blockProviderName: String = "managed-apps-block",
        managedProviderName: String = "managed-apps",
        wgOutboundName: String,
        allowLAN: Bool
    ) -> RuleOrderValidation {
        ClashRuleValidator.validateRuleOrder(
            rules: rules,
            blockProviderName: blockProviderName,
            managedProviderName: managedProviderName,
            wgOutboundName: wgOutboundName,
            allowLAN: allowLAN
        )
    }

    public static func validateOutboundSafety(
        outboundName: String,
        proxies: [String: ClashProxyInfo]
    ) -> OutboundSafetyStatus {
        ClashRuleValidator.validateOutboundSafety(
            outboundName: outboundName,
            proxies: proxies
        )
    }

    // MARK: - Active Profile Detection Helpers

    private func findClashVergeActiveProfile() -> String? {
        let profilesIndex = clashVergeDirectory.appendingPathComponent("profiles.yaml")
        guard let content = try? String(contentsOf: profilesIndex, encoding: .utf8),
              let currentUID = Self.parseTopLevelYAMLValue(forKey: "current", in: content),
              !currentUID.isEmpty else {
            return nil
        }
        let candidate = clashVergeDirectory
            .appendingPathComponent("profiles", isDirectory: true)
            .appendingPathComponent("\(currentUID).yaml")
        return FileManager.default.fileExists(atPath: candidate.path) ? candidate.path : nil
    }

    private func findFlClashActiveProfile() -> String? {
        let profilesDir = flClashDirectory.appendingPathComponent("profiles", isDirectory: true)
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: profilesDir,
            includingPropertiesForKeys: [.contentModificationDateKey],
            options: [.skipsHiddenFiles]
        ) else {
            return nil
        }
        let yamls = items.filter { url in
            let ext = url.pathExtension.lowercased()
            return ext == "yaml" || ext == "yml"
        }
        let sorted = yamls.sorted { lhs, rhs in
            let lDate = (try? lhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let rDate = (try? rhs.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return lDate > rDate
        }
        return sorted.first?.path
    }

    private static func stripMatchingQuotes(_ value: String) -> String {
        guard value.count >= 2 else { return value }
        if (value.hasPrefix("'") && value.hasSuffix("'")) || (value.hasPrefix("\"") && value.hasSuffix("\"")) {
            return String(value.dropFirst().dropLast())
        }
        return value
    }

    private static func firstNonNil(_ candidates: [String?]) -> String? {
        for candidate in candidates {
            if let value = candidate, !value.isEmpty {
                return value
            }
        }
        return nil
    }
}
