import Foundation
import CryptoKit

// MARK: - Shared Config Patch Error & Backup Helper

public enum ConfigPatchError: Error, LocalizedError, Equatable, Sendable {
    case missingOutboundName
    case fileNotFound(String)
    case invalidConfiguration(String)

    public var errorDescription: String? {
        switch self {
        case .missingOutboundName:
            return "未配置专属 WireGuard 出站名称，无法写入置顶规则"
        case .fileNotFound(let path):
            return "找不到配置文件：\(path)"
        case .invalidConfiguration(let detail):
            return "配置无效：\(detail)"
        }
    }
}

/// FlClash 修补与重载结果
public struct FlClashPatchResult: Equatable, Sendable {
    public let managedRuleFileURL: URL
    public let blockRuleFileURL: URL
    public let syncedHashedPaths: [URL]
    public let patchedConfigURLs: [URL]
    public let ruleValidation: RuleOrderValidation?

    public init(
        managedRuleFileURL: URL,
        blockRuleFileURL: URL,
        syncedHashedPaths: [URL] = [],
        patchedConfigURLs: [URL] = [],
        ruleValidation: RuleOrderValidation? = nil
    ) {
        self.managedRuleFileURL = managedRuleFileURL
        self.blockRuleFileURL = blockRuleFileURL
        self.syncedHashedPaths = syncedHashedPaths
        self.patchedConfigURLs = patchedConfigURLs
        self.ruleValidation = ruleValidation
    }
}

/// FlClash 配置与规则集修补器
/// - 首次修补前仅保留单一 `.routeguard.bak` 初始备份（绝不覆盖已有备份）
/// - 规则文件写入 FlClash `SAFE_PATHS` 目录内，并同步写入哈希 provider 路径
/// - 通过 `PUT /configs?force=true` 热重载并刷新双规则集
public struct FlClashConfigPatcher: Sendable {
    public let flClashDirectory: URL
    public let managedProviderName: String
    public let blockProviderName: String

    public init(
        flClashDir: URL = RouteGuardPaths.flClashConfigDirectory,
        managedProviderName: String = "managed-apps",
        blockProviderName: String = "managed-apps-block"
    ) {
        self.flClashDirectory = flClashDir
        self.managedProviderName = managedProviderName
        self.blockProviderName = blockProviderName
    }

    public var configFileURL: URL {
        flClashDirectory.appendingPathComponent("config.yaml")
    }

    public var managedRuleFileURL: URL {
        flClashDirectory.appendingPathComponent("routeguard-managed-apps.yaml")
    }

    public var blockRuleFileURL: URL {
        flClashDirectory.appendingPathComponent("routeguard-managed-apps-block.yaml")
    }

    /// 首次修补前创建单一 `.routeguard.bak` 初始备份；若备份已存在则绝不覆写
    public static func createInitialBackupIfNeeded(for fileURL: URL) throws {
        let fm = FileManager.default
        guard fm.fileExists(atPath: fileURL.path) else { return }
        let backupURL = URL(fileURLWithPath: fileURL.path + ".routeguard.bak")
        guard !fm.fileExists(atPath: backupURL.path) else { return }
        try fm.copyItem(at: fileURL, to: backupURL)
    }

    /// 仅同步规则文件（主路径 + 哈希 provider 路径）
    @discardableResult
    public func syncRuleFiles(
        ruleSets: GeneratedRuleSets,
        hashedManagedPaths: [URL] = [],
        hashedBlockPaths: [URL] = [],
        onlyIfChanged: Bool = false
    ) throws -> [URL] {
        try RuleGenerator.writeRuleSets(
            ruleSets,
            managedURL: managedRuleFileURL,
            blockURL: blockRuleFileURL,
            onlyIfChanged: onlyIfChanged
        )

        var synced: [URL] = []
        let discovered = discoverHashedProviderPaths()

        let managedTargets = deduplicateURLs(hashedManagedPaths + discovered.managed)
        for target in managedTargets {
            try RuleGenerator.writeAtomic(content: ruleSets.managedYAML, to: target, onlyIfChanged: onlyIfChanged)
            synced.append(target)
        }

        let blockTargets = deduplicateURLs(hashedBlockPaths + discovered.block)
        for target in blockTargets {
            try RuleGenerator.writeAtomic(content: ruleSets.blockYAML, to: target, onlyIfChanged: onlyIfChanged)
            synced.append(target)
        }

        return synced
    }

    /// 写入规则文件、通过控制口刷新双规则集，并核验 Clash 内存中的实际规则条数是否与预期一致；
    /// 若条数不符或 provider 缺失返回 `false`（调用方可立即回退执行完整 `applyAndReload`）。
    public func syncAndVerifyRuleProviders(
        ruleSets: GeneratedRuleSets,
        expectedManagedCount: Int,
        expectedBlockCount: Int,
        hashedManagedPaths: [URL] = [],
        hashedBlockPaths: [URL] = [],
        client: any ClashAPIControlling
    ) async throws -> Bool {
        _ = try syncRuleFiles(
            ruleSets: ruleSets,
            hashedManagedPaths: hashedManagedPaths,
            hashedBlockPaths: hashedBlockPaths,
            onlyIfChanged: false
        )

        try await client.updateRuleProvider(name: blockProviderName)
        try await client.updateRuleProvider(name: managedProviderName)

        let providers = try await client.getRuleProviders().providers
        guard let managedProvider = providers[managedProviderName],
              let blockProvider = providers[blockProviderName] else {
            return false
        }

        return (managedProvider.ruleCount ?? -1) == expectedManagedCount
            && (blockProvider.ruleCount ?? -1) == expectedBlockCount
    }

    /// 幂等修补 FlClash YAML 内容（不访问网络与磁盘，便于单元测试）
    public func patchConfigYAML(
        _ originalYAML: String,
        wgOutboundName: String,
        allowLAN: Bool,
        managedPath: String? = nil,
        blockPath: String? = nil
    ) throws -> String {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ConfigPatchError.missingOutboundName
        }

        let resolvedManagedPath = managedPath ?? managedRuleFileURL.path
        let resolvedBlockPath = blockPath ?? blockRuleFileURL.path

        var yaml = originalYAML
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "mode", value: "rule")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "ipv6", value: "false")
        yaml = YAMLConfigEditor.setTopLevelScalar(in: yaml, key: "find-process-mode", value: "always")
        yaml = YAMLConfigEditor.patchDNSSection(
            in: yaml,
            ensureProxyServerNameserver: false
        )
        yaml = YAMLConfigEditor.upsertRuleProviders(
            in: yaml,
            providers: [
                .file(name: managedProviderName, path: resolvedManagedPath),
                .file(name: blockProviderName, path: resolvedBlockPath)
            ]
        )
        yaml = YAMLConfigEditor.patchRulesSection(
            in: yaml,
            blockProviderName: blockProviderName,
            managedProviderName: managedProviderName,
            wgOutboundName: outbound,
            allowLAN: allowLAN
        )
        return yaml
    }

    /// 写入规则文件、修补 `config.yaml`（及可选活动 profile）、`PUT /configs?force=true` 热重载并刷新双规则集
    public func applyAndReload(
        ruleSets: GeneratedRuleSets,
        wgOutboundName: String,
        allowLAN: Bool,
        activeProfileURL: URL? = nil,
        hashedManagedPaths: [URL] = [],
        hashedBlockPaths: [URL] = [],
        client: any ClashAPIControlling
    ) async throws -> FlClashPatchResult {
        let outbound = wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !outbound.isEmpty else {
            throw ConfigPatchError.missingOutboundName
        }

        let synced = try syncRuleFiles(
            ruleSets: ruleSets,
            hashedManagedPaths: hashedManagedPaths,
            hashedBlockPaths: hashedBlockPaths
        )

        var patchedURLs: [URL] = []

        // 修补主 config.yaml
        let configOriginal: String
        if FileManager.default.fileExists(atPath: configFileURL.path) {
            try Self.createInitialBackupIfNeeded(for: configFileURL)
            configOriginal = try String(contentsOf: configFileURL, encoding: .utf8)
        } else {
            configOriginal = ""
        }
        let patchedConfig = try patchConfigYAML(
            configOriginal,
            wgOutboundName: outbound,
            allowLAN: allowLAN
        )
        try RuleGenerator.writeAtomic(content: patchedConfig, to: configFileURL)
        patchedURLs.append(configFileURL)

        // 可选：同步修补活动 profile YAML
        if let profileURL = activeProfileURL,
           profileURL.standardizedFileURL != configFileURL.standardizedFileURL,
           FileManager.default.fileExists(atPath: profileURL.path) {
            try Self.createInitialBackupIfNeeded(for: profileURL)
            let profileOriginal = try String(contentsOf: profileURL, encoding: .utf8)
            let patchedProfile = try patchConfigYAML(
                profileOriginal,
                wgOutboundName: outbound,
                allowLAN: allowLAN
            )
            try RuleGenerator.writeAtomic(content: patchedProfile, to: profileURL)
            patchedURLs.append(profileURL)
        }

        // FlClash 使用 force=true 热重载并刷新双规则集
        try await client.reloadConfig(path: configFileURL.path, force: true)
        try await client.updateRuleProvider(name: blockProviderName)
        try await client.updateRuleProvider(name: managedProviderName)

        let validation: RuleOrderValidation?
        if let rulesResponse = try? await client.getRules() {
            validation = ClashRuleValidator.validateRuleOrder(
                rules: rulesResponse.rules,
                blockProviderName: blockProviderName,
                managedProviderName: managedProviderName,
                wgOutboundName: outbound,
                allowLAN: allowLAN
            )
        } else {
            validation = nil
        }

        return FlClashPatchResult(
            managedRuleFileURL: managedRuleFileURL,
            blockRuleFileURL: blockRuleFileURL,
            syncedHashedPaths: synced,
            patchedConfigURLs: patchedURLs,
            ruleValidation: validation
        )
    }

    /// 扫描 `<flClashDir>/profiles/providers/<id>/rules/<md5>` 目录下已存在的哈希规则文件
    public func discoverHashedProviderPaths() -> (managed: [URL], block: [URL]) {
        let providersRoot = flClashDirectory
            .appendingPathComponent("profiles", isDirectory: true)
            .appendingPathComponent("providers", isDirectory: true)
        let fm = FileManager.default
        guard let profileDirs = try? fm.contentsOfDirectory(
            at: providersRoot,
            includingPropertiesForKeys: [.isDirectoryKey],
            options: [.skipsHiddenFiles]
        ) else {
            return ([], [])
        }

        let managedCandidates = Set([
            managedProviderName,
            managedRuleFileURL.lastPathComponent,
            Self.md5Hex(managedRuleFileURL.path),
            Self.md5Hex(managedProviderName),
            Self.md5Hex("./\(managedRuleFileURL.lastPathComponent)")
        ])
        let blockCandidates = Set([
            blockProviderName,
            blockRuleFileURL.lastPathComponent,
            Self.md5Hex(blockRuleFileURL.path),
            Self.md5Hex(blockProviderName),
            Self.md5Hex("./\(blockRuleFileURL.lastPathComponent)")
        ])

        var managedFound: [URL] = []
        var blockFound: [URL] = []

        for dir in profileDirs {
            let rulesDir = dir.appendingPathComponent("rules", isDirectory: true)
            guard let files = try? fm.contentsOfDirectory(
                at: rulesDir,
                includingPropertiesForKeys: nil,
                options: [.skipsHiddenFiles]
            ) else {
                continue
            }
            for file in files {
                let name = file.lastPathComponent
                let stem = file.deletingPathExtension().lastPathComponent
                if managedCandidates.contains(name) || managedCandidates.contains(stem) {
                    managedFound.append(file)
                } else if blockCandidates.contains(name) || blockCandidates.contains(stem) {
                    blockFound.append(file)
                }
            }
        }

        return (managedFound, blockFound)
    }

    public static func md5Hex(_ input: String) -> String {
        let digest = Insecure.MD5.hash(data: Data(input.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    private func deduplicateURLs(_ urls: [URL]) -> [URL] {
        var seen = Set<String>()
        var result: [URL] = []
        for url in urls {
            let key = url.standardizedFileURL.path
            if seen.insert(key).inserted {
                result.append(url)
            }
        }
        return result
    }
}

// MARK: - Internal Zero-Dependency Idempotent YAML Config Editor

internal enum YAMLRuleProviderSpec {
    case file(name: String, path: String)
    case inline(name: String, payload: [String])

    var name: String {
        switch self {
        case .file(let name, _): return name
        case .inline(let name, _): return name
        }
    }

    func renderLines(indent: String) -> [String] {
        let fieldIndent = indent + "  "
        let itemIndent = fieldIndent + "  "
        switch self {
        case .file(let name, let path):
            return [
                "\(indent)\(name):",
                "\(fieldIndent)type: file",
                "\(fieldIndent)behavior: classical",
                "\(fieldIndent)path: \(RuleGenerator.yamlSingleQuoted(path))"
            ]
        case .inline(let name, let payload):
            var lines = [
                "\(indent)\(name):",
                "\(fieldIndent)type: inline",
                "\(fieldIndent)behavior: classical"
            ]
            if payload.isEmpty {
                lines.append("\(fieldIndent)payload: []")
            } else {
                lines.append("\(fieldIndent)payload:")
                for item in payload {
                    lines.append("\(itemIndent)- \(RuleGenerator.yamlSingleQuoted(item))")
                }
            }
            return lines
        }
    }
}

internal enum YAMLConfigEditor {
    static let defaultProxyServerNameservers: [String] = ["223.5.5.5", "1.1.1.1"]

    // MARK: - Line Splitting & Joining

    static func splitLines(_ text: String) -> [String] {
        guard !text.isEmpty else { return [] }
        let normalized = text
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        var lines = normalized.components(separatedBy: "\n")
        if lines.last == "" {
            lines.removeLast()
        }
        return lines
    }

    static func joinLines(_ lines: [String]) -> String {
        var trimmed = lines
        while trimmed.last?.trimmingCharacters(in: .whitespaces).isEmpty == true {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty else { return "" }
        return trimmed.joined(separator: "\n") + "\n"
    }

    static func leadingSpaces(_ line: String) -> Int {
        var count = 0
        for ch in line {
            if ch == " " {
                count += 1
            } else if ch == "\t" {
                count += 2
            } else {
                break
            }
        }
        return count
    }

    static func isBlankOrComment(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        return trimmed.isEmpty || trimmed.hasPrefix("#")
    }

    static func topLevelKey(of line: String) -> String? {
        guard !line.isEmpty, leadingSpaces(line) == 0 else { return nil }
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, !trimmed.hasPrefix("#"), !trimmed.hasPrefix("-"), trimmed != "---", trimmed != "..." else {
            return nil
        }
        guard let colon = line.firstIndex(of: ":") else { return nil }
        let rawKey = line[..<colon].trimmingCharacters(in: .whitespaces)
        return unquote(rawKey)
    }

    static func mappingKey(of line: String, expectedIndent: Int) -> String? {
        guard !isBlankOrComment(line), leadingSpaces(line) == expectedIndent else { return nil }
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard !trimmed.hasPrefix("-") else { return nil }
        guard let colon = trimmed.firstIndex(of: ":") else { return nil }
        let rawKey = trimmed[..<colon].trimmingCharacters(in: .whitespaces)
        return unquote(rawKey)
    }

    static func unquote(_ value: String) -> String {
        guard value.count >= 2 else { return value }
        if (value.hasPrefix("'") && value.hasSuffix("'")) || (value.hasPrefix("\"") && value.hasSuffix("\"")) {
            return String(value.dropFirst().dropLast())
        }
        return value
    }

    static func isSequenceItemLine(_ line: String) -> Bool {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        return trimmed == "-" || trimmed.hasPrefix("- ") || trimmed.hasPrefix("-\t")
    }

    /// 查找指定顶层键的起止范围（不含末尾不属于该节的空行）
    static func findTopLevelSectionRange(key: String, in lines: [String]) -> Range<Int>? {
        guard let start = lines.firstIndex(where: { topLevelKey(of: $0) == key }) else {
            return nil
        }
        var end = start + 1
        while end < lines.count {
            let line = lines[end]
            if !isBlankOrComment(line) && leadingSpaces(line) == 0 {
                // YAML 允许顶层序列项采用 0 空格缩进（如 Clash Verge serde_yaml 输出的 rules / proxies / proxy-groups）
                if isSequenceItemLine(line) {
                    end += 1
                    continue
                }
                break
            }
            end += 1
        }
        // 回退尾随空行，确保幂等不累积空行
        while end > start + 1 && lines[end - 1].trimmingCharacters(in: .whitespaces).isEmpty {
            end -= 1
        }
        return start..<end
    }

    /// 提取 YAML 中 `proxies:` 与 `proxy-groups:` 已声明的全部出站/策略组名称（支持块映射与流式 `{name: ...}`）
    static func extractDefinedOutboundNames(from yaml: String) -> Set<String> {
        let lines = splitLines(yaml)
        var names: Set<String> = []
        for sectionKey in ["proxies", "proxy-groups"] {
            guard let range = findTopLevelSectionRange(key: sectionKey, in: lines) else {
                continue
            }
            let body = Array(lines[(range.lowerBound + 1)..<range.upperBound])
            guard let itemIndent = body.filter(isSequenceItemLine).map(leadingSpaces).min() else {
                continue
            }

            var currentPropIndent: Int?
            for line in body {
                guard !isBlankOrComment(line) else { continue }
                let indent = leadingSpaces(line)
                if indent == itemIndent && isSequenceItemLine(line) {
                    currentPropIndent = nil
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    let afterDash = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
                    guard !afterDash.isEmpty else { continue }
                    if afterDash.hasPrefix("{") {
                        if let flowName = extractNameFromFlowMapping(afterDash), !flowName.isEmpty {
                            names.insert(flowName)
                        }
                    } else if let colon = afterDash.firstIndex(of: ":") {
                        let key = unquote(afterDash[..<colon].trimmingCharacters(in: .whitespaces))
                        if key == "name" {
                            let val = ClashConfigDiscovery.parseYAMLScalarValue(
                                String(afterDash[afterDash.index(after: colon)...])
                            )
                            if !val.isEmpty {
                                names.insert(val)
                            }
                        }
                    }
                } else if indent > itemIndent {
                    if currentPropIndent == nil {
                        currentPropIndent = indent
                    }
                    if indent == currentPropIndent,
                       let key = mappingKey(of: line, expectedIndent: indent),
                       key == "name",
                       let colon = line.firstIndex(of: ":") {
                        let val = ClashConfigDiscovery.parseYAMLScalarValue(
                            String(line[line.index(after: colon)...])
                        )
                        if !val.isEmpty {
                            names.insert(val)
                        }
                    }
                }
            }
        }
        return names
    }

    private static func extractNameFromFlowMapping(_ flow: String) -> String? {
        guard flow.hasPrefix("{") else { return nil }
        let inner = flow.dropFirst().dropLast(flow.hasSuffix("}") ? 1 : 0)
        // 简单词法扫描顶级逗号分隔键值对，忽略引号内逗号
        var parts: [String] = []
        var current = ""
        var inSingle = false
        var inDouble = false
        var escaping = false
        var braceDepth = 0
        var bracketDepth = 0

        for ch in inner {
            if escaping {
                current.append(ch)
                escaping = false
                continue
            }
            if inDouble && ch == "\\" {
                current.append(ch)
                escaping = true
                continue
            }
            if ch == "'" && !inDouble {
                inSingle.toggle()
                current.append(ch)
                continue
            }
            if ch == "\"" && !inSingle {
                inDouble.toggle()
                current.append(ch)
                continue
            }
            if !inSingle && !inDouble {
                if ch == "{" { braceDepth += 1 }
                else if ch == "}" { braceDepth = max(0, braceDepth - 1) }
                else if ch == "[" { bracketDepth += 1 }
                else if ch == "]" { bracketDepth = max(0, bracketDepth - 1) }
                else if ch == "," && braceDepth == 0 && bracketDepth == 0 {
                    parts.append(current)
                    current = ""
                    continue
                }
            }
            current.append(ch)
        }
        if !current.isEmpty {
            parts.append(current)
        }

        for part in parts {
            guard let colon = part.firstIndex(of: ":") else { continue }
            let key = unquote(part[..<colon].trimmingCharacters(in: .whitespaces))
            if key == "name" {
                let rawVal = String(part[part.index(after: colon)...])
                return ClashConfigDiscovery.parseYAMLScalarValue(rawVal)
            }
        }
        return nil
    }

    // MARK: - Top-Level Scalar

    static func setTopLevelScalar(in yaml: String, key: String, value: String) -> String {
        var lines = splitLines(yaml)
        let rendered = "\(key): \(value)"
        if let range = findTopLevelSectionRange(key: key, in: lines) {
            lines.replaceSubrange(range, with: [rendered])
        } else {
            // 插入在文件开头注释块之后，保持 0 空格缩进
            var insertIndex = 0
            while insertIndex < lines.count {
                let t = lines[insertIndex].trimmingCharacters(in: .whitespaces)
                if t.hasPrefix("#") || t == "---" {
                    insertIndex += 1
                } else {
                    break
                }
            }
            lines.insert(rendered, at: insertIndex)
        }
        return joinLines(lines)
    }

    // MARK: - DNS Section & Flat DNS Config

    static func patchDNSSection(
        in yaml: String,
        ensureProxyServerNameserver: Bool,
        defaultNameservers: [String] = defaultProxyServerNameservers
    ) -> String {
        var lines = splitLines(yaml)
        if let range = findTopLevelSectionRange(key: "dns", in: lines) {
            let bodyLines = Array(lines[(range.lowerBound + 1)..<range.upperBound])
            let updatedBody = patchMappingLines(
                bodyLines,
                indent: "  ",
                scalars: [
                    ("respect-rules", "true"),
                    ("ipv6", "false")
                ],
                ensureNonEmptyList: ensureProxyServerNameserver
                    ? ("proxy-server-nameserver", defaultNameservers)
                    : nil
            )
            lines.replaceSubrange(range, with: ["dns:"] + updatedBody)
        } else {
            var block = [
                "dns:",
                "  enable: true",
                "  ipv6: false",
                "  respect-rules: true"
            ]
            if ensureProxyServerNameserver {
                block.append("  proxy-server-nameserver:")
                for ns in defaultNameservers {
                    block.append("    - \(ns)")
                }
            }
            lines.append(contentsOf: block)
        }
        return joinLines(lines)
    }

    static func patchFlatDNSYAML(
        in yaml: String,
        defaultNameservers: [String] = defaultProxyServerNameservers
    ) -> String {
        let lines = splitLines(yaml)
        // 若文件显式包在顶级 `dns:` 下，按节修补；否则按 Clash Verge `dns_config.yaml` 扁平顶级键修补
        if findTopLevelSectionRange(key: "dns", in: lines) != nil {
            return patchDNSSection(
                in: yaml,
                ensureProxyServerNameserver: true,
                defaultNameservers: defaultNameservers
            )
        }
        let updated = patchMappingLines(
            lines,
            indent: "",
            scalars: [
                ("respect-rules", "true"),
                ("ipv6", "false")
            ],
            ensureNonEmptyList: ("proxy-server-nameserver", defaultNameservers)
        )
        return joinLines(updated)
    }

    // MARK: - TUN Section

    static func patchTUNEnable(in yaml: String, enabled: Bool) -> String {
        var lines = splitLines(yaml)
        let boolLiteral = enabled ? "true" : "false"
        if let range = findTopLevelSectionRange(key: "tun", in: lines) {
            let bodyLines = Array(lines[(range.lowerBound + 1)..<range.upperBound])
            let updatedBody = patchMappingLines(
                bodyLines,
                indent: "  ",
                scalars: [("enable", boolLiteral)],
                ensureNonEmptyList: nil
            )
            lines.replaceSubrange(range, with: ["tun:"] + updatedBody)
        } else {
            lines.append("tun:")
            lines.append("  enable: \(boolLiteral)")
        }
        return joinLines(lines)
    }

    // MARK: - Rule Providers Section

    static func upsertRuleProviders(in yaml: String, providers: [YAMLRuleProviderSpec]) -> String {
        var lines = splitLines(yaml)
        let targetNames = Set(providers.map(\.name))

        if let range = findTopLevelSectionRange(key: "rule-providers", in: lines) {
            let body = Array(lines[(range.lowerBound + 1)..<range.upperBound])
            // 确定现有子项缩进，默认 2 空格
            let childIndentCount = body.first(where: { !isBlankOrComment($0) }).map(leadingSpaces) ?? 2
            let childIndent = String(repeating: " ", count: max(2, childIndentCount))

            // 移除同名旧 provider 子块，保留其他用户 provider
            var preserved: [String] = []
            var idx = 0
            while idx < body.count {
                let line = body[idx]
                if let childKey = mappingKey(of: line, expectedIndent: childIndent.count),
                   targetNames.contains(childKey) {
                    idx += 1
                    while idx < body.count {
                        let next = body[idx]
                        if !isBlankOrComment(next) && leadingSpaces(next) <= childIndent.count {
                            break
                        }
                        idx += 1
                    }
                    continue
                }
                preserved.append(line)
                idx += 1
            }

            while preserved.last?.trimmingCharacters(in: .whitespaces).isEmpty == true {
                preserved.removeLast()
            }

            var newSection: [String] = ["rule-providers:"]
            newSection.append(contentsOf: preserved)
            for provider in providers {
                newSection.append(contentsOf: provider.renderLines(indent: childIndent))
            }
            lines.replaceSubrange(range, with: newSection)
        } else {
            var newSection: [String] = ["rule-providers:"]
            for provider in providers {
                newSection.append(contentsOf: provider.renderLines(indent: "  "))
            }
            lines.append(contentsOf: newSection)
        }

        return joinLines(lines)
    }

    // MARK: - Rules Section

    static func patchRulesSection(
        in yaml: String,
        blockProviderName: String,
        managedProviderName: String,
        wgOutboundName: String,
        allowLAN: Bool
    ) -> String {
        var lines = splitLines(yaml)
        let blockRuleStr = "RULE-SET,\(blockProviderName),REJECT"
        let managedRuleStr = "RULE-SET,\(managedProviderName),\(wgOutboundName)"
        let blockLine = "  - \(formatRuleScalar(blockRuleStr))"
        let managedLine = "  - \(formatRuleScalar(managedRuleStr))"

        if let range = findTopLevelSectionRange(key: "rules", in: lines) {
            let body = Array(lines[(range.lowerBound + 1)..<range.upperBound])

            // 1. 过滤掉既有 RouteGuard 双规则集条目（防重复）
            var filtered: [String] = []
            for line in body {
                if let rawRule = extractListItemText(line),
                   let parsed = parseRuleString(rawRule),
                   isRouteGuardRule(parsed, blockProviderName: blockProviderName, managedProviderName: managedProviderName) {
                    continue
                }
                filtered.append(line)
            }

            // 对齐原文件 rules 列表项缩进（兼容 Clash Verge serde_yaml 的 0 空格 `- ...` 与标准 2 空格 `  - ...`）
            let itemIndents = filtered.filter(isSequenceItemLine).map(leadingSpaces)
            let resolvedIndentCount = itemIndents.min() ?? 2
            let ruleIndent = String(repeating: " ", count: resolvedIndentCount)
            let alignedBlockLine = "\(ruleIndent)- \(formatRuleScalar(blockRuleStr))"
            let alignedManagedLine = "\(ruleIndent)- \(formatRuleScalar(managedRuleStr))"

            // 若历史上存在混用缩进（如 0 空格与 2 空格交错），统一归一化修复为合法 YAML
            if Set(itemIndents).count > 1 {
                filtered = filtered.map { line in
                    guard isSequenceItemLine(line) else { return line }
                    return ruleIndent + line.trimmingCharacters(in: .whitespaces)
                }
            }

            // 2. 分离前置允许保留的规则（/32 WG 直连、回环，以及 allowLAN 下的私网/LAN 规则）
            var leadingPreserved: [String] = []
            var remaining: [String] = []
            var stillInPrefix = true

            for line in filtered {
                if !stillInPrefix {
                    remaining.append(line)
                    continue
                }
                if isBlankOrComment(line) {
                    leadingPreserved.append(line)
                    continue
                }
                if let rawRule = extractListItemText(line),
                   let parsed = parseRuleString(rawRule),
                   ClashRuleValidator.isAllowedPrecedingRule(parsed, allowLAN: allowLAN) {
                    leadingPreserved.append(line)
                } else {
                    stillInPrefix = false
                    remaining.append(line)
                }
            }

            var newSection: [String] = ["rules:"]
            newSection.append(contentsOf: leadingPreserved)
            newSection.append(alignedBlockLine)
            newSection.append(alignedManagedLine)
            newSection.append(contentsOf: remaining)
            lines.replaceSubrange(range, with: newSection)
        } else {
            lines.append("rules:")
            lines.append(blockLine)
            lines.append(managedLine)
        }

        return joinLines(lines)
    }

    // MARK: - Internal Mapping Helper

    private static func patchMappingLines(
        _ bodyLines: [String],
        indent: String,
        scalars: [(String, String)],
        ensureNonEmptyList: (String, [String])?
    ) -> [String] {
        var result = bodyLines
        let expectedIndent = indent.count

        // 更新或插入标量键
        for (key, value) in scalars {
            let rendered = "\(indent)\(key): \(value)"
            if let idx = result.firstIndex(where: { mappingKey(of: $0, expectedIndent: expectedIndent) == key }) {
                result[idx] = rendered
            } else {
                result.append(rendered)
            }
        }

        // 确保指定列表键非空（如 dns.proxy-server-nameserver）
        if let (listKey, defaultValues) = ensureNonEmptyList {
            if let keyIdx = result.firstIndex(where: { mappingKey(of: $0, expectedIndent: expectedIndent) == listKey }) {
                let keyLine = result[keyIdx]
                let afterColon = keyLine.firstIndex(of: ":").map {
                    String(keyLine[keyLine.index(after: $0)...]).trimmingCharacters(in: .whitespaces)
                } ?? ""

                // 检查子项范围（完整支持 YAML 同缩进序列，例如 serde_yaml 的 `  proxy-server-nameserver:\n  - 223.5.5.5`）
                var endIdx = keyIdx + 1
                var itemLineIndices: [Int] = []
                while endIdx < result.count {
                    let line = result[endIdx]
                    if !isBlankOrComment(line) {
                        let lineIndent = leadingSpaces(line)
                        if lineIndent < expectedIndent {
                            break
                        }
                        if lineIndent == expectedIndent && !isSequenceItemLine(line) {
                            break
                        }
                        if isSequenceItemLine(line) {
                            itemLineIndices.append(endIdx)
                        }
                    }
                    endIdx += 1
                }

                let hasNonEmptyBlockItems = !itemLineIndices.isEmpty
                let hasInlineNonEmpty = isNonEmptyInlineYAMLArray(afterColon)
                if !hasInlineNonEmpty && !hasNonEmptyBlockItems {
                    // 回退末尾空行，避免吞掉节间空行
                    var replaceEnd = endIdx
                    while replaceEnd > keyIdx + 1 && result[replaceEnd - 1].trimmingCharacters(in: .whitespaces).isEmpty {
                        replaceEnd -= 1
                    }
                    var replacement = ["\(indent)\(listKey):"]
                    for item in defaultValues {
                        replacement.append("\(indent)  - \(item)")
                    }
                    result.replaceSubrange(keyIdx..<replaceEnd, with: replacement)
                } else if hasNonEmptyBlockItems {
                    // 自愈修复历史混用缩进（例如既有 `    - 223.5.5.5` 后跟 `  - 223.5.5.5`）并去重
                    let itemIndents = Set(itemLineIndices.map { leadingSpaces(result[$0]) })
                    if itemIndents.count > 1 {
                        let canonicalIndent = String(repeating: " ", count: itemIndents.min() ?? expectedIndent)
                        var normalizedBlock: [String] = []
                        var seenValues = Set<String>()
                        for idx in (keyIdx + 1)..<endIdx {
                            let line = result[idx]
                            if isSequenceItemLine(line) {
                                let trimmed = line.trimmingCharacters(in: .whitespaces)
                                let valueKey = extractListItemText(line) ?? trimmed
                                if seenValues.insert(valueKey).inserted {
                                    normalizedBlock.append(canonicalIndent + trimmed)
                                }
                            } else {
                                normalizedBlock.append(line)
                            }
                        }
                        result.replaceSubrange((keyIdx + 1)..<endIdx, with: normalizedBlock)
                    }
                }
            } else {
                result.append("\(indent)\(listKey):")
                for item in defaultValues {
                    result.append("\(indent)  - \(item)")
                }
            }
        }

        return result
    }

    private static func isNonEmptyInlineYAMLArray(_ raw: String) -> Bool {
        let stripped = stripInlineComment(raw).trimmingCharacters(in: .whitespaces)
        guard stripped.hasPrefix("["), stripped.hasSuffix("]") else { return false }
        let inner = stripped.dropFirst().dropLast().trimmingCharacters(in: .whitespacesAndNewlines)
        return !inner.isEmpty
    }

    private static func stripInlineComment(_ raw: String) -> String {
        if let range = raw.range(of: " #") ?? raw.range(of: "\t#") {
            return String(raw[..<range.lowerBound])
        }
        return raw
    }

    private static func formatRuleScalar(_ rule: String) -> String {
        let needsQuotes = rule.contains("'")
            || rule.contains("\"")
            || rule.contains(":")
            || rule.contains("#")
            || rule.contains("{")
            || rule.contains("}")
            || rule.contains("[")
            || rule.contains("]")
            || rule.hasPrefix(" ")
            || rule.hasSuffix(" ")
        return needsQuotes ? RuleGenerator.yamlSingleQuoted(rule) : rule
    }

    private static func extractListItemText(_ line: String) -> String? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("-") else { return nil }
        let afterDash = String(trimmed.dropFirst()).trimmingCharacters(in: .whitespaces)
        guard !afterDash.isEmpty else { return nil }
        return ClashConfigDiscovery.parseYAMLScalarValue(afterDash)
    }

    private static func parseRuleString(_ raw: String) -> ClashRule? {
        let parts = raw.split(separator: ",", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard parts.count >= 2 else { return nil }
        let type = parts[0]
        if parts.count == 2 {
            // 如 MATCH,DIRECT
            return ClashRule(type: type, payload: "", proxy: parts[1])
        }
        let payload = parts[1]
        let proxy = parts[2]
        return ClashRule(type: type, payload: payload, proxy: proxy)
    }

    private static func isRouteGuardRule(
        _ rule: ClashRule,
        blockProviderName: String,
        managedProviderName: String
    ) -> Bool {
        let typeUpper = rule.type.uppercased()
        guard typeUpper == "RULE-SET" || typeUpper == "RULESET" else { return false }
        return rule.payload == blockProviderName || rule.payload == managedProviderName
    }
}
