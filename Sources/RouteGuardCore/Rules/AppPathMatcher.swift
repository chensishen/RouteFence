import Foundation

/// 进程路径匹配与系统/Clash 保护路径校验（供 Rules、Guardian、Traffic、Watchdog 共享）
public enum AppPathMatcher {
    private static let protectedSystemPrefixes: [String] = [
        "/System/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/libexec/",
        "/usr/share/",
        "/usr/standalone/",
        "/bin/",
        "/sbin/",
        "/Library/Apple/",
        "/Library/PrivilegedHelperTools/"
    ]

    private static let protectedSystemExactPaths: Set<String> = [
        "/",
        "/System",
        "/usr",
        "/usr/local",
        "/usr/local/bin",
        "/usr/local/sbin",
        "/opt",
        "/opt/homebrew",
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/Users",
        "/tmp",
        "/var",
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

    private static let genericInterpreterNames: Set<String> = [
        "node", "nodejs",
        "python", "python2", "python3",
        "sh", "bash", "zsh", "dash", "fish", "csh", "tcsh",
        "env", "ruby", "perl", "java",
        "bun", "deno", "uv", "npx", "npm", "pnpm", "yarn"
    ]

    private static let genericContainerDirectoryNames: Set<String> = [
        "bin", "sbin", "lib", "libexec",
        "versions", "releases", "packages", "standalone",
        "local", "share", "opt", "cellar", "caskroom",
        "helpers", "macos", "contents", "resources",
        "agent-runtimes", "node_modules"
    ]

    private static let genericScriptEntrypoints: Set<String> = [
        "index.js", "cli.js", "main.js", "app.js", "dist.js",
        "index.mjs", "cli.mjs", "main.mjs",
        "index.cjs", "cli.cjs",
        "index.ts", "cli.ts", "main.ts",
        "__main__.py"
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

    /// 拒绝系统核心路径、通用容器目录、Clash 客户端自身及 RouteGuard/RouteFence 自身进入围栏列表
    public static func isProtectedSystemOrClashPath(_ path: String) -> Bool {
        let normalized = normalizePath(path)
        guard !normalized.isEmpty else { return true }
        if protectedSystemExactPaths.contains(normalized) {
            return true
        }
        let home = normalizePath(NSHomeDirectory())
        if !home.isEmpty {
            let protectedHomeContainers: Set<String> = [
                home,
                "\(home)/.local",
                "\(home)/.local/bin",
                "\(home)/bin"
            ]
            if protectedHomeContainers.contains(normalized) {
                return true
            }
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

    /// 若文件在磁盘上存在且符号链接解析后的规范路径不同于原路径，则返回解析后的规范路径；否则返回 `nil`
    public static func resolveSymlinkPath(_ path: String) -> String? {
        let normalized = normalizePath(path)
        guard !normalized.isEmpty,
              FileManager.default.fileExists(atPath: normalized) else {
            return nil
        }
        let resolved = normalizePath(URL(fileURLWithPath: normalized).resolvingSymlinksInPath().path)
        guard !resolved.isEmpty, resolved != normalized else {
            return nil
        }
        return resolved
    }

    /// 若文件在磁盘上存在则返回解析符号链接后的规范路径，否则返回规范化原路径
    public static func canonicalPath(_ path: String) -> String {
        let normalized = normalizePath(path)
        guard !normalized.isEmpty,
              FileManager.default.fileExists(atPath: normalized) else {
            return normalized
        }
        let resolved = normalizePath(URL(fileURLWithPath: normalized).resolvingSymlinksInPath().path)
        return resolved.isEmpty ? normalized : resolved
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

    /// 判断名称是否为通用的解释器 / Shell / 运行时（禁止写入全局 `PROCESS-NAME-REGEX`）
    public static func isGenericInterpreterName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        if genericInterpreterNames.contains(lower) {
            return true
        }
        if lower.hasPrefix("python") {
            let suffix = lower.dropFirst(6)
            if suffix.isEmpty || suffix.allSatisfy({ $0.isNumber || $0 == "." }) {
                return true
            }
        }
        return false
    }

    /// 判断名称是否为通用的版本 / 包容器目录名（仅通过 `PROCESS-PATH-REGEX` 匹配，绝不写入 `PROCESS-NAME-REGEX`）
    public static func isGenericContainerDirectoryName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        return genericContainerDirectoryNames.contains(lower)
    }

    private static func isVersionLikeName(_ name: String) -> Bool {
        let stripped = (name.hasPrefix("v") || name.hasPrefix("V")) ? String(name.dropFirst()) : name
        guard let first = stripped.first, first.isNumber else { return false }
        let prefixBeforeDash = stripped.split(separator: "-", maxSplits: 1).first.map(String.init) ?? stripped
        let parts = prefixBeforeDash.split(separator: ".", omittingEmptySubsequences: false)
        return parts.count >= 2 && parts.allSatisfy { !$0.isEmpty && $0.allSatisfy(\.isNumber) }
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

    /// 提取用于 `PROCESS-NAME-REGEX` 的安全进程名前缀列表：
    /// - `.app` 应用包行为与 `processNamePrefix(bundlePath:appName:)` 完全一致
    /// - 命令行工具从主路径、`extraPaths` 及磁盘符号链接目标中提取多个有效命令名，并自动排除目录、通用解释器、容器目录及纯版本号文件名
    public static func processNamePrefixes(
        bundlePath: String,
        extraPaths: [String] = [],
        appName: String? = nil
    ) -> [String] {
        let normalizedBundle = normalizePath(bundlePath)
        guard !normalizedBundle.isEmpty else { return [] }

        if normalizedBundle.lowercased().hasSuffix(".app") {
            if let prefix = processNamePrefix(bundlePath: normalizedBundle, appName: appName) {
                return [prefix]
            }
            return []
        }

        let fm = FileManager.default
        var result: [String] = []
        var seen = Set<String>()

        func considerCandidateName(_ rawName: String) {
            let trimmed = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty,
                  !trimmed.hasPrefix("."),
                  !trimmed.contains(where: \.isWhitespace),
                  !isGenericInterpreterName(trimmed),
                  !isGenericContainerDirectoryName(trimmed),
                  !genericScriptEntrypoints.contains(trimmed.lowercased()),
                  !isVersionLikeName(trimmed) else {
                return
            }
            if seen.insert(trimmed).inserted {
                result.append(trimmed)
            }
        }

        let candidatePaths = [normalizedBundle] + extraPaths.map(normalizePath)
        for path in candidatePaths {
            guard !path.isEmpty, !isProtectedSystemOrClashPath(path) else {
                continue
            }

            var isDir: ObjCBool = false
            let exists = fm.fileExists(atPath: path, isDirectory: &isDir)
            if exists && isDir.boolValue {
                continue
            }

            let last = (path as NSString).lastPathComponent
            considerCandidateName(last)

            if exists, let resolved = resolveSymlinkPath(path) {
                var resolvedIsDir: ObjCBool = false
                let resolvedExists = fm.fileExists(atPath: resolved, isDirectory: &resolvedIsDir)
                if !(resolvedExists && resolvedIsDir.boolValue), !isProtectedSystemOrClashPath(resolved) {
                    let resolvedLast = (resolved as NSString).lastPathComponent
                    considerCandidateName(resolvedLast)
                }
            }
        }

        if result.isEmpty, let appName {
            let trimmedAppName = appName.trimmingCharacters(in: .whitespacesAndNewlines)
            considerCandidateName(trimmedAppName)
        }

        return result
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
