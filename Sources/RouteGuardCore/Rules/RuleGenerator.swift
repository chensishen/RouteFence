import Foundation
import Darwin

/// 双规则集（`managed-apps` 与 `managed-apps-block`）生成结果
public struct GeneratedRuleSets: Equatable, Sendable {
    public let managedRules: [String]
    public let blockRules: [String]
    public let managedYAML: String
    public let blockYAML: String

    public init(
        managedRules: [String],
        blockRules: [String],
        managedYAML: String,
        blockYAML: String
    ) {
        self.managedRules = managedRules
        self.blockRules = blockRules
        self.managedYAML = managedYAML
        self.blockYAML = blockYAML
    }
}

/// 围栏双规则集生成器（含 K1：为每个围栏内应用同时生成 PROCESS-PATH-REGEX 与 PROCESS-NAME-REGEX）
public enum RuleGenerator {
    /// 生成双规则集（原始规则数组 + YAML 文本）
    /// - Parameters:
    ///   - apps: 围栏应用列表（仅 `enabled == true` 且非受保护路径的应用生效）
    ///   - masterEnabled: 围栏总开关；关闭时清空用户应用规则（仅保留常驻探针）
    ///   - blockAllManaged: 专属线路关闭（`!lineEnabled`）时全部围栏内应用切入 `managed-apps-block`
    ///   - forceBlockAll: 线路异常/策略组回退触发的强制断网（`lineDownBlocked`）
    ///   - egressProbePath: 独立出口 IP 探针可执行文件路径；提供时始终写入 `managed-apps`
    public static func generate(
        apps: [ManagedApp],
        masterEnabled: Bool,
        blockAllManaged: Bool,
        forceBlockAll: Bool = false,
        egressProbePath: String? = nil
    ) -> GeneratedRuleSets {
        let probeRules = buildProbeRules(egressProbePath: egressProbePath)

        guard masterEnabled else {
            let managed = deduplicatePreservingOrder(probeRules)
            let block: [String] = []
            return GeneratedRuleSets(
                managedRules: managed,
                blockRules: block,
                managedYAML: renderYAML(rules: managed),
                blockYAML: renderYAML(rules: block)
            )
        }

        let appRules = buildAppRules(for: apps)
        let shouldBlock = blockAllManaged || forceBlockAll

        let blockRules: [String]
        let managedRules: [String]
        if shouldBlock {
            blockRules = appRules
            // managed-apps-block 严格排在 managed-apps 之前触发 REJECT；
            // managed-apps 保留探针常驻及围栏内应用规则（纵深防御）
            managedRules = deduplicatePreservingOrder(probeRules + appRules)
        } else {
            blockRules = []
            managedRules = deduplicatePreservingOrder(appRules + probeRules)
        }

        return GeneratedRuleSets(
            managedRules: managedRules,
            blockRules: blockRules,
            managedYAML: renderYAML(rules: managedRules),
            blockYAML: renderYAML(rules: blockRules)
        )
    }

    /// 为已启用的围栏内应用构建规则列表：
    /// 1. `PROCESS-PATH-REGEX,^<escaped>(/|$)`（覆盖 `bundlePath` 与每个 `extraPath`）
    /// 2. `PROCESS-NAME-REGEX,^<escaped>( |$)`（K1：补齐路径无法解析时的进程名匹配缺口）
    public static func buildAppRules(for apps: [ManagedApp]) -> [String] {
        var rules: [String] = []
        for app in apps where app.enabled {
            guard isSafeRuleInput(app.bundlePath) else { continue }
            let normalizedBundle = AppPathMatcher.normalizePath(app.bundlePath)
            guard !normalizedBundle.isEmpty,
                  !AppPathMatcher.isProtectedSystemOrClashPath(normalizedBundle) else {
                continue
            }

            for rawPath in app.allMatchPaths {
                guard isSafeRuleInput(rawPath) else { continue }
                let normalized = AppPathMatcher.normalizePath(rawPath)
                guard !normalized.isEmpty,
                      !AppPathMatcher.isProtectedSystemOrClashPath(normalized) else {
                    continue
                }
                let regex = AppPathMatcher.processPathRegex(for: normalized)
                rules.append("PROCESS-PATH-REGEX,\(regex)")
            }

            // K1: 为每个围栏内应用同步生成 PROCESS-NAME-REGEX
            for prefix in AppPathMatcher.processNamePrefixes(
                bundlePath: normalizedBundle,
                extraPaths: app.extraPaths,
                appName: app.name
            ) where isSafeRuleInput(prefix) && !prefix.isEmpty {
                let nameRegex = AppPathMatcher.processNameRegex(for: prefix)
                rules.append("PROCESS-NAME-REGEX,\(nameRegex)")
            }
        }
        return deduplicatePreservingOrder(rules)
    }

    /// 将规则数组渲染为 Mihomo classical rule-provider YAML
    public static func renderYAML(rules: [String]) -> String {
        let cleaned = rules.filter { isSafeRuleInput($0) && !$0.isEmpty }
        guard !cleaned.isEmpty else {
            return "payload: []\n"
        }
        var lines: [String] = ["payload:"]
        lines.reserveCapacity(cleaned.count + 1)
        for rule in cleaned {
            lines.append("  - \(yamlSingleQuoted(rule))")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// 严格 YAML 单引号转义（`'` → `''`，剔除换行与 NUL 字符以防注入）
    public static func yamlSingleQuoted(_ value: String) -> String {
        let sanitized = value
            .replacingOccurrences(of: "\0", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
        let escaped = sanitized.replacingOccurrences(of: "'", with: "''")
        return "'\(escaped)'"
    }

    /// 同目录临时文件 + POSIX `rename` 原子写入（确保 Mihomo 热加载时绝不读到半截文件）
    public static func writeAtomic(
        content: String,
        to url: URL,
        onlyIfChanged: Bool = false
    ) throws {
        let fm = FileManager.default
        let data = Data(content.utf8)

        if onlyIfChanged,
           let existing = try? Data(contentsOf: url),
           existing == data {
            return
        }

        let directory = url.deletingLastPathComponent()
        try fm.createDirectory(at: directory, withIntermediateDirectories: true)

        let tempName = ".\(url.lastPathComponent).routeguard.tmp.\(UUID().uuidString)"
        let tempURL = directory.appendingPathComponent(tempName)

        do {
            try data.write(to: tempURL, options: [])
            if Darwin.rename(tempURL.path, url.path) != 0 {
                let err = errno
                try? fm.removeItem(at: tempURL)
                throw NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(err),
                    userInfo: [
                        NSLocalizedDescriptionKey: "原子替换文件失败 (\(url.lastPathComponent)): errno=\(err)"
                    ]
                )
            }
        } catch {
            try? fm.removeItem(at: tempURL)
            throw error
        }
    }

    /// 原子写入双规则集 YAML 文件
    public static func writeRuleSets(
        _ ruleSets: GeneratedRuleSets,
        managedURL: URL,
        blockURL: URL,
        onlyIfChanged: Bool = false
    ) throws {
        try writeAtomic(content: ruleSets.managedYAML, to: managedURL, onlyIfChanged: onlyIfChanged)
        try writeAtomic(content: ruleSets.blockYAML, to: blockURL, onlyIfChanged: onlyIfChanged)
    }

    // MARK: - Private Helpers

    private static func buildProbeRules(egressProbePath: String?) -> [String] {
        guard let rawPath = egressProbePath, isSafeRuleInput(rawPath) else {
            return []
        }
        let normalized = AppPathMatcher.normalizePath(rawPath)
        guard !normalized.isEmpty else { return [] }
        return ["PROCESS-PATH-REGEX,\(AppPathMatcher.processPathRegex(for: normalized))"]
    }

    private static func isSafeRuleInput(_ value: String) -> Bool {
        !value.contains("\n") && !value.contains("\r") && !value.contains("\0")
    }

    private static func deduplicatePreservingOrder(_ items: [String]) -> [String] {
        var seen = Set<String>()
        var result: [String] = []
        result.reserveCapacity(items.count)
        for item in items {
            if seen.insert(item).inserted {
                result.append(item)
            }
        }
        return result
    }
}
