import Foundation

/// 进程路径匹配与系统/Clash 保护路径校验（供 Rules、Guardian、Traffic、Watchdog 共享）
public enum AppPathMatcher {
    private static let protectedSystemPrefixes: [String] = [
        "/System/",
        "/usr/",
        "/bin/",
        "/sbin/",
        "/Library/Apple/",
        "/Library/PrivilegedHelperTools/"
    ]

    private static let protectedSystemExactPaths: Set<String> = [
        "/",
        "/System",
        "/usr",
        "/bin",
        "/sbin",
        "/Applications",
        "/Library",
        "/Applications/RouteGuard.app",
        "/Applications/RouteFence.app",
        "/Applications/FlClash.app",
        "/Applications/Clash Verge.app",
        "/Applications/Clash Verge Rev.app"
    ]

    private static let protectedClashKeywords: [String] = [
        "flclash",
        "clash verge",
        "clash-verge",
        "verge-mihomo",
        "routeguard",
        "routefence"
    ]

    public static func normalizePath(_ path: String) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        var normalized = (trimmed as NSString).standardizingPath
        while normalized.count > 1 && normalized.hasSuffix("/") {
            normalized.removeLast()
        }
        return normalized
    }

    /// 拒绝系统核心路径、Clash 客户端自身及 RouteGuard/RouteFence 自身进入围栏列表
    public static func isProtectedSystemOrClashPath(_ path: String) -> Bool {
        let normalized = normalizePath(path)
        guard !normalized.isEmpty else { return true }
        if protectedSystemExactPaths.contains(normalized) {
            return true
        }
        for prefix in protectedSystemPrefixes where normalized.hasPrefix(prefix) {
            return true
        }
        let lower = normalized.lowercased()
        let lastComponent = (lower as NSString).lastPathComponent
        for keyword in protectedClashKeywords {
            if lastComponent.contains(keyword) || lower.contains("/\(keyword).app") || lower.contains("/\(keyword)/") {
                return true
            }
        }
        return false
    }

    /// 判断进程路径是否属于目标路径（精确相等或其子路径，防止 `/App.app` 误匹配 `/App.app2`）
    public static func matches(processPath: String, targetPath: String) -> Bool {
        let proc = normalizePath(processPath)
        let target = normalizePath(targetPath)
        guard !proc.isEmpty, !target.isEmpty else { return false }
        if proc == target { return true }
        return proc.hasPrefix(target + "/")
    }

    /// 判断进程路径是否属于指定 ManagedApp（含 bundlePath 与 extraPaths）
    public static func matches(processPath: String, app: ManagedApp) -> Bool {
        for path in app.allMatchPaths {
            if matches(processPath: processPath, targetPath: path) {
                return true
            }
        }
        return false
    }

    /// 从 `.app` 路径或应用名提取用于 `PROCESS-NAME-REGEX` 的进程名前缀（K1 & Guardian 共享，确保规则口径完全一致）
    public static func processNamePrefix(bundlePath: String, appName: String? = nil) -> String? {
        let normalized = normalizePath(bundlePath)
        let candidate: String
        if normalized.lowercased().hasSuffix(".app") {
            let last = (normalized as NSString).lastPathComponent
            candidate = String(last.dropLast(4)).trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let appName, !appName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            candidate = appName.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            let last = (normalized as NSString).lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
            candidate = last
        }
        guard !candidate.isEmpty else { return nil }
        return candidate
    }

    /// 转义 Go / RE2 正则元字符
    public static func escapeRE2(_ literal: String) -> String {
        let meta: Set<Character> = ["\\", ".", "+", "*", "?", "(", ")", "|", "[", "]", "{", "}", "^", "$"]
        var out = ""
        out.reserveCapacity(literal.count + 8)
        for ch in literal {
            if meta.contains(ch) {
                out.append("\\")
            }
            out.append(ch)
        }
        return out
    }

    /// 生成 `PROCESS-PATH-REGEX` 正则表达式：`^<escaped>(/|$)`
    public static func processPathRegex(for path: String) -> String {
        let normalized = normalizePath(path)
        return "^\(escapeRE2(normalized))(/|$)"
    }

    /// 生成 `PROCESS-NAME-REGEX` 正则表达式：`^<escaped>( |$)`
    public static func processNameRegex(for prefix: String) -> String {
        let cleaned = prefix.trimmingCharacters(in: .whitespacesAndNewlines)
        return "^\(escapeRE2(cleaned))( |$)"
    }
}
