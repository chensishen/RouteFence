import Foundation
import Security

/// 内置断网守护配置与规则集生成器（Section 6.5 / K1 一致性，Sendable）
public enum GuardianConfigGenerator: Sendable {
    public static let lanBypassIPv4CIDRs: [String] = [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "169.254.0.0/16"
    ]

    public static let lanBypassIPv6CIDRs: [String] = [
        "fc00::/7",
        "fe80::/10"
    ]

    /// 生成 32 字符随机十六进制控制口密钥（优先使用 SecRandomCopyBytes，回退 SystemRandomNumberGenerator）
    public static func generateRandomSecret(byteCount: Int = 16) -> String {
        let count = max(16, byteCount)
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        if status != errSecSuccess {
            var rng = SystemRandomNumberGenerator()
            for idx in 0..<count {
                bytes[idx] = UInt8.random(in: 0...255, using: &rng)
            }
        }
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    /// YAML 单引号安全编码（单引号内反斜杠为字面量，仅需将 `'` 转义为 `''`）
    public static func yamlSingleQuoted(_ value: String) -> String {
        let cleaned = value
            .replacingOccurrences(of: "\0", with: "")
            .replacingOccurrences(of: "\r", with: "")
            .replacingOccurrences(of: "\n", with: "")
        let escaped = cleaned.replacingOccurrences(of: "'", with: "''")
        return "'\(escaped)'"
    }

    /// 提取已启用围栏内应用的双模态规则条目（PROCESS-PATH-REGEX + PROCESS-NAME-REGEX，与 K1 口径一致）
    private static func managedAppsRuleEntries(config: GuardianConfig) -> [String] {
        let sanitized = config.sanitized()
        let enabledApps = sanitized.enabledApps
        guard !enabledApps.isEmpty else {
            return []
        }

        var entries: [String] = []
        var seen = Set<String>()

        func appendUnique(_ rule: String) {
            if seen.insert(rule).inserted {
                entries.append(rule)
            }
        }

        for app in enabledApps {
            // 1. PROCESS-PATH-REGEX for bundlePath & extraPaths
            var paths = [app.bundlePath]
            for extra in app.extraPaths where !extra.isEmpty && !paths.contains(extra) {
                paths.append(extra)
            }
            for path in paths {
                let regex = AppPathMatcher.processPathRegex(for: path)
                appendUnique("PROCESS-PATH-REGEX,\(regex)")
            }

            // 2. PROCESS-NAME-REGEX using AppPathMatcher.processNamePrefixes (K1 consistent)
            for prefix in AppPathMatcher.processNamePrefixes(
                bundlePath: app.bundlePath,
                extraPaths: app.extraPaths,
                appName: app.name
            ) {
                let nameRegex = AppPathMatcher.processNameRegex(for: prefix)
                appendUnique("PROCESS-NAME-REGEX,\(nameRegex)")
            }
        }

        return entries
    }

    /// 生成 `guard-managed-apps.yaml`：
    /// 为每个已启用围栏内应用同时生成 `PROCESS-PATH-REGEX`（主路径与扩展路径）和 `PROCESS-NAME-REGEX`（与 K1 口径一致）
    public static func generateManagedAppsRulesYAML(config: GuardianConfig) -> String {
        let entries = managedAppsRuleEntries(config: config)
        guard !entries.isEmpty else {
            return "payload: []\n"
        }

        var lines: [String] = ["payload:"]
        for entry in entries {
            lines.append("  - \(yamlSingleQuoted(entry))")
        }
        return lines.joined(separator: "\n") + "\n"
    }

    /// 生成 `guard-mihomo-active.yaml`（Section 6.5）：
    /// - 独立 gvisor TUN (`198.20.0.1/30` / `fdfe:dcba:9877::1/126`)，`auto-route: false`
    /// - 显式关闭 DNS 劫持（`dns.enable: false`, `dns.fake-ip-range: "198.20.0.1/16"`, `tun.dns-mode: disabled`, `tun.dns-hijack: []`）
    /// - 内嵌 `type: inline` 规则集，确保 `PUT /configs?force=true {"payload": ...}` 100% 原子生效
    /// - 严格规则顺序：放行 Clash/Verge -> (可选放行局域网) -> `RULE-SET,managed-apps,REJECT` -> `198.18.0.0/15 REJECT` -> `MATCH,DIRECT`
    public static func generateActiveMihomoConfig(
        config: GuardianConfig,
        rulesFilePath: String,
        secret: String
    ) -> String {
        _ = rulesFilePath
        let sanitized = config.sanitized()
        let managedEntries = managedAppsRuleEntries(config: sanitized)
        let controller = "\(GuardianRouteTable.guardianControllerHost):\(GuardianRouteTable.guardianControllerPort)"

        var lines: [String] = [
            "external-controller: \(controller)",
            "secret: \(yamlSingleQuoted(secret))",
            "mode: rule",
            "find-process-mode: always",
            "ipv6: true",
            "allow-lan: false",
            "log-level: warning",
            "",
            "dns:",
            "  enable: false",
            "  fake-ip-range: \"\(GuardianRouteTable.guardianFakeIPRange)\"",
            "",
            "tun:",
            "  enable: true",
            "  stack: gvisor",
            "  auto-route: false",
            "  auto-detect-interface: true",
            "  dns-mode: disabled",
            "  dns-hijack: []",
            "  inet4-address: [\"\(GuardianRouteTable.guardianTUNIPv4CIDR)\"]",
            "  inet6-address: [\"\(GuardianRouteTable.guardianTUNIPv6CIDR)\"]",
            "",
            "rule-providers:",
            "  managed-apps:",
            "    type: inline",
            "    behavior: classical"
        ]

        if managedEntries.isEmpty {
            lines.append("    payload: []")
        } else {
            lines.append("    payload:")
            for entry in managedEntries {
                lines.append("      - \(yamlSingleQuoted(entry))")
            }
        }

        lines.append("")
        lines.append("rules:")

        // 1. Allow FlClash / Clash Verge & Service Helpers -> DIRECT
        for prefix in GuardianRouteTable.allowedClashPathPrefixes {
            let regex = AppPathMatcher.processPathRegex(for: prefix)
            lines.append("  - \(yamlSingleQuoted("PROCESS-PATH-REGEX,\(regex),DIRECT"))")
        }
        for processName in GuardianRouteTable.allowedClashProcessNames {
            lines.append("  - \(yamlSingleQuoted("PROCESS-NAME,\(processName),DIRECT"))")
        }

        // 2. Optional LAN bypass -> DIRECT
        if sanitized.allowLAN {
            for cidr in lanBypassIPv4CIDRs {
                lines.append("  - \(yamlSingleQuoted("IP-CIDR,\(cidr),DIRECT,no-resolve"))")
            }
            for cidr in lanBypassIPv6CIDRs {
                lines.append("  - \(yamlSingleQuoted("IP-CIDR6,\(cidr),DIRECT,no-resolve"))")
            }
        }

        // 3. Managed apps rule-set -> REJECT
        lines.append("  - 'RULE-SET,managed-apps,REJECT'")

        // 4. Drop stale Clash Fake-IPs -> REJECT
        lines.append("  - \(yamlSingleQuoted("IP-CIDR,\(GuardianRouteTable.clashFakeIPRejectCIDR),REJECT,no-resolve"))")

        // 5. All other (non-fenced) traffic -> DIRECT
        lines.append("  - 'MATCH,DIRECT'")

        return lines.joined(separator: "\n") + "\n"
    }

    /// 生成 `guard-mihomo-idle.yaml`：零 TUN、零 DNS 干预的最小空闲配置
    public static func generateIdleMihomoConfig(secret: String) -> String {
        let controller = "\(GuardianRouteTable.guardianControllerHost):\(GuardianRouteTable.guardianControllerPort)"
        let lines: [String] = [
            "external-controller: \(controller)",
            "secret: \(yamlSingleQuoted(secret))",
            "mode: rule",
            "allow-lan: false",
            "ipv6: false",
            "log-level: warning",
            "",
            "dns:",
            "  enable: false",
            "",
            "tun:",
            "  enable: false",
            "",
            "rules:",
            "  - 'MATCH,DIRECT'"
        ]
        return lines.joined(separator: "\n") + "\n"
    }
}
