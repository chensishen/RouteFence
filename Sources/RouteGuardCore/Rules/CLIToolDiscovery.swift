import Foundation

/// 命令行工具可执行文件类型分类
public enum CLIToolBinaryKind: Equatable, Hashable, Sendable {
    case nativeMachO
    case script(interpreter: String)
    case directory
    case unknown

    public var displayLabel: String {
        switch self {
        case .nativeMachO:
            return "原生二进制"
        case .script(let interpreter):
            return "脚本 (\(interpreter))"
        case .directory:
            return "目录"
        case .unknown:
            return "可执行文件"
        }
    }

    public var isScriptWrapper: Bool {
        if case .script = self {
            return true
        }
        return false
    }
}

/// 内置常见命令行工具预设定义
public struct CLIToolPreset: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let displayName: String
    public let subtitle: String
    public let symbolName: String
    public let commandNames: [String]
    public let knownCandidatePaths: [String]
    public let versionContainerDirectories: [String]

    public init(
        id: String,
        displayName: String,
        subtitle: String,
        symbolName: String,
        commandNames: [String],
        knownCandidatePaths: [String],
        versionContainerDirectories: [String] = []
    ) {
        self.id = id
        self.displayName = displayName
        self.subtitle = subtitle
        self.symbolName = symbolName
        self.commandNames = commandNames
        self.knownCandidatePaths = knownCandidatePaths
        self.versionContainerDirectories = versionContainerDirectories
    }
}

/// 自动发现或手动解析后的命令行工具信息
public struct DiscoveredCLITool: Identifiable, Equatable, Hashable, Sendable {
    public let id: String
    public let presetID: String?
    public let displayName: String
    public let subtitle: String
    public let symbolName: String
    public let isInstalled: Bool
    public let primaryPath: String
    public let extraPaths: [String]
    public let binaryKind: CLIToolBinaryKind
    public let matchedProcessNames: [String]
    public let warningMessage: String?

    public init(
        id: String,
        presetID: String? = nil,
        displayName: String,
        subtitle: String,
        symbolName: String,
        isInstalled: Bool,
        primaryPath: String,
        extraPaths: [String] = [],
        binaryKind: CLIToolBinaryKind,
        matchedProcessNames: [String] = [],
        warningMessage: String? = nil
    ) {
        self.id = id
        self.presetID = presetID
        self.displayName = displayName
        self.subtitle = subtitle
        self.symbolName = symbolName
        self.isInstalled = isInstalled
        self.primaryPath = primaryPath
        self.extraPaths = extraPaths
        self.binaryKind = binaryKind
        self.matchedProcessNames = matchedProcessNames
        self.warningMessage = warningMessage
    }

    /// 转换为可持久化与下发规则的 `ManagedApp`（未安装或受保护路径返回 `nil`）
    public func toManagedApp(enabled: Bool = true) -> ManagedApp? {
        guard isInstalled else { return nil }
        let normalizedPrimary = AppPathMatcher.normalizePath(primaryPath)
        guard !normalizedPrimary.isEmpty,
              normalizedPrimary.hasPrefix("/"),
              !AppPathMatcher.isProtectedSystemOrClashPath(normalizedPrimary) else {
            return nil
        }

        let filteredExtras = extraPaths
            .map { AppPathMatcher.normalizePath($0) }
            .filter { !$0.isEmpty && $0 != normalizedPrimary && !AppPathMatcher.isProtectedSystemOrClashPath($0) }

        return ManagedApp(
            name: displayName,
            bundleID: "cli:\(id)",
            bundlePath: normalizedPrimary,
            extraPaths: filteredExtras,
            enabled: enabled,
            blockNetwork: true
        )
    }
}

/// 自定义命令 / 路径解析错误
public enum CLIToolResolutionError: Error, LocalizedError, Equatable, Sendable {
    case emptyInput
    case invalidPath(String)
    case notFound(String)
    case notExecutable(String)
    case protectedPath(String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput:
            return "请输入命令名或可执行文件绝对路径"
        case .invalidPath(let path):
            return "无效路径：\(path)"
        case .notFound(let target):
            return "未在 PATH 或常用目录中找到可执行命令：\(target)"
        case .notExecutable(let path):
            return "目标路径不是可执行文件：\(path)"
        case .protectedPath(let path):
            return "系统核心或 Clash/RouteFence 自身路径禁止加入围栏：\(path)"
        }
    }
}

/// 命令行工具自动发现、二进制分类、符号链接与版本容器解析器
public enum CLIToolDiscovery {
    private static let machoMagicNumbers: Set<UInt32> = [
        0xFEEDFACE,
        0xFEEDFACF,
        0xCEFAEDFE,
        0xCFFAEDFE,
        0xCAFEBABE,
        0xBEBAFECA
    ]

    private static let standardSearchTemplates: [String] = [
        "~/.local/bin",
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/usr/local/sbin",
        "~/.bun/bin",
        "~/.cargo/bin",
        "~/go/bin",
        "~/.volta/bin",
        "~/.npm-global/bin",
        "~/.opencode/bin",
        "~/.claude/local",
        "~/.antigravity/bin"
    ]

    public static let presets: [CLIToolPreset] = [
        CLIToolPreset(
            id: "claude-code",
            displayName: "Claude Code",
            subtitle: "Anthropic 官方命令行编码助手",
            symbolName: "terminal.fill",
            commandNames: ["claude"],
            knownCandidatePaths: [
                "~/.local/bin/claude",
                "~/.claude/local/claude",
                "/opt/homebrew/bin/claude",
                "/usr/local/bin/claude"
            ],
            versionContainerDirectories: [
                "~/.local/share/claude/versions",
                "~/Library/Application Support/orca/agent-runtimes/claude",
                "~/.claude/local"
            ]
        ),
        CLIToolPreset(
            id: "codex-cli",
            displayName: "Codex CLI",
            subtitle: "OpenAI 命令行编码与代理工具",
            symbolName: "apple.terminal.on.rectangle",
            commandNames: ["codex"],
            knownCandidatePaths: [
                "~/.local/bin/codex",
                "/opt/homebrew/bin/codex",
                "/usr/local/bin/codex"
            ],
            versionContainerDirectories: [
                "~/.codex/packages/standalone/releases",
                "~/.codex/packages"
            ]
        ),
        CLIToolPreset(
            id: "antigravity-cli",
            displayName: "Antigravity CLI",
            subtitle: "Antigravity / agy 命令行工具",
            symbolName: "chevron.left.forwardslash.chevron.right",
            commandNames: ["agy", "antigravity", "antigravity-hans"],
            knownCandidatePaths: [
                "~/.local/bin/agy",
                "~/.local/bin/antigravity",
                "~/.local/bin/antigravity-hans",
                "/opt/homebrew/bin/agy",
                "/usr/local/bin/agy",
                "/usr/local/bin/antigravity-hans",
                "/Applications/Antigravity.app/Contents/Resources/app/bin/antigravity"
            ],
            versionContainerDirectories: [
                "~/.antigravity/bin"
            ]
        ),
        CLIToolPreset(
            id: "gemini-cli",
            displayName: "Gemini CLI",
            subtitle: "Google Gemini 命令行 AI 助手",
            symbolName: "sparkles",
            commandNames: ["gemini"],
            knownCandidatePaths: [
                "~/.local/bin/gemini",
                "/opt/homebrew/bin/gemini",
                "/usr/local/bin/gemini",
                "~/.npm-global/bin/gemini",
                "~/.bun/bin/gemini"
            ]
        ),
        CLIToolPreset(
            id: "opencode-cli",
            displayName: "OpenCode CLI",
            subtitle: "开源终端 AI 编码助手",
            symbolName: "terminal",
            commandNames: ["opencode"],
            knownCandidatePaths: [
                "~/.opencode/bin/opencode",
                "~/.local/bin/opencode",
                "/opt/homebrew/bin/opencode",
                "/usr/local/bin/opencode"
            ],
            versionContainerDirectories: [
                "~/.opencode/bin"
            ]
        ),
        CLIToolPreset(
            id: "cursor-agent",
            displayName: "Cursor Agent CLI",
            subtitle: "Cursor 命令行代理工具",
            symbolName: "cursorarrow.rays",
            commandNames: ["cursor-agent"],
            knownCandidatePaths: [
                "~/.local/bin/cursor-agent",
                "/opt/homebrew/bin/cursor-agent",
                "/usr/local/bin/cursor-agent"
            ]
        ),
        CLIToolPreset(
            id: "gh-cli",
            displayName: "GitHub CLI",
            subtitle: "GitHub 官方命令行工具 (gh)",
            symbolName: "chevron.left.slash.chevron.right",
            commandNames: ["gh"],
            knownCandidatePaths: [
                "/opt/homebrew/bin/gh",
                "/usr/local/bin/gh",
                "~/.local/bin/gh"
            ]
        ),
        CLIToolPreset(
            id: "aider-cli",
            displayName: "Aider",
            subtitle: "Git 集成 AI 结对编程命令行工具",
            symbolName: "command",
            commandNames: ["aider"],
            knownCandidatePaths: [
                "~/.local/bin/aider",
                "/opt/homebrew/bin/aider",
                "/usr/local/bin/aider"
            ]
        )
    ]

    /// 合并环境变量 `PATH` 与 macOS 常见命令行工具目录，按出现顺序去重
    public static func defaultSearchDirectories(
        homeDirectory: String = NSHomeDirectory(),
        environmentPATH: String? = ProcessInfo.processInfo.environment["PATH"]
    ) -> [String] {
        var directories: [String] = []
        var seen = Set<String>()

        func appendDirectory(_ raw: String) {
            let expanded = expandHome(raw, homeDirectory: homeDirectory)
            guard !expanded.isEmpty, expanded.hasPrefix("/") else { return }
            if seen.insert(expanded).inserted {
                directories.append(expanded)
            }
        }

        if let environmentPATH, !environmentPATH.isEmpty {
            for entry in environmentPATH.split(separator: ":") {
                appendDirectory(String(entry))
            }
        }

        for template in standardSearchTemplates {
            appendDirectory(template)
        }

        return directories
    }

    /// 检查磁盘可执行文件头（Mach-O 二进制 / `#!` 脚本包装器 / 目录 / 其他）
    public static func inspectExecutable(at path: String) -> CLIToolBinaryKind {
        let normalized = AppPathMatcher.normalizePath(path)
        guard !normalized.isEmpty else { return .unknown }

        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: normalized, isDirectory: &isDir) else {
            return .unknown
        }
        if isDir.boolValue {
            return .directory
        }

        let resolved = AppPathMatcher.canonicalPath(normalized)
        var resolvedIsDir: ObjCBool = false
        if fm.fileExists(atPath: resolved, isDirectory: &resolvedIsDir), resolvedIsDir.boolValue {
            return .directory
        }

        guard let handle = FileHandle(forReadingAtPath: resolved) else {
            return .unknown
        }
        defer { try? handle.close() }

        let data: Data
        do {
            data = try handle.read(upToCount: 128) ?? Data()
        } catch {
            return .unknown
        }
        guard !data.isEmpty else { return .unknown }

        if data.count >= 4 {
            let magic = (UInt32(data[0]) << 24)
                | (UInt32(data[1]) << 16)
                | (UInt32(data[2]) << 8)
                | UInt32(data[3])
            if machoMagicNumbers.contains(magic) {
                return .nativeMachO
            }
        }

        if data.count >= 2, data[0] == 0x23, data[1] == 0x21 { // "#!"
            if let interpreter = parseShebangInterpreter(from: data) {
                return .script(interpreter: interpreter)
            }
        }

        return .unknown
    }

    /// 扫描预设命令行工具（已安装的排在前面，并保留各自预设顺序）
    public static func discoverInstalledTools(
        presets: [CLIToolPreset] = CLIToolDiscovery.presets,
        homeDirectory: String = NSHomeDirectory(),
        searchPaths: [String]? = nil
    ) -> [DiscoveredCLITool] {
        let effectiveDirectories: [String]
        let includeSystemCandidates: Bool
        if let searchPaths {
            effectiveDirectories = searchPaths
                .map { expandHome($0, homeDirectory: homeDirectory) }
                .filter { !$0.isEmpty && $0.hasPrefix("/") }
            includeSystemCandidates = false
        } else {
            effectiveDirectories = defaultSearchDirectories(homeDirectory: homeDirectory)
            includeSystemCandidates = true
        }

        var installedTools: [DiscoveredCLITool] = []
        var uninstalledTools: [DiscoveredCLITool] = []

        for preset in presets {
            let tool = discoverPreset(
                preset,
                homeDirectory: homeDirectory,
                searchDirectories: effectiveDirectories,
                includeSystemCandidates: includeSystemCandidates
            )
            if tool.isInstalled {
                installedTools.append(tool)
            } else {
                uninstalledTools.append(tool)
            }
        }

        return installedTools + uninstalledTools
    }

    /// 解析自定义命令名或可执行文件路径（支持 `~/` 展开、PATH 搜索、符号链接追踪与系统路径拦截）
    public static func resolveCustomCommand(
        _ input: String,
        customName: String? = nil,
        homeDirectory: String = NSHomeDirectory(),
        searchPaths: [String]? = nil
    ) -> Result<DiscoveredCLITool, CLIToolResolutionError> {
        let trimmed = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failure(.emptyInput)
        }
        guard !trimmed.contains("\0"), !trimmed.contains("\n"), !trimmed.contains("\r") else {
            return .failure(.invalidPath(trimmed))
        }

        let fm = FileManager.default
        let isExplicitPath = trimmed.contains("/") || trimmed.hasPrefix("~")
        let resolvedPrimaryPath: String

        if isExplicitPath {
            let expanded = expandHome(trimmed, homeDirectory: homeDirectory)
            guard !expanded.isEmpty, expanded.hasPrefix("/") else {
                return .failure(.invalidPath(trimmed))
            }
            if isProtectedPath(expanded, homeDirectory: homeDirectory) {
                return .failure(.protectedPath(expanded))
            }
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: expanded, isDirectory: &isDir) else {
                return .failure(.notFound(expanded))
            }
            guard !isDir.boolValue, fm.isExecutableFile(atPath: expanded) else {
                return .failure(.notExecutable(expanded))
            }
            if let symlinkTarget = AppPathMatcher.resolveSymlinkPath(expanded),
               isProtectedPath(symlinkTarget, homeDirectory: homeDirectory) {
                return .failure(.protectedPath(symlinkTarget))
            }
            resolvedPrimaryPath = expanded
        } else {
            guard !trimmed.contains(where: \.isWhitespace) else {
                return .failure(.invalidPath(trimmed))
            }
            let dirs = (searchPaths ?? defaultSearchDirectories(homeDirectory: homeDirectory))
                .map { expandHome($0, homeDirectory: homeDirectory) }
                .filter { !$0.isEmpty && $0.hasPrefix("/") }

            var matchedExecutable: String?
            var matchedProtected: String?
            var matchedNonExecutable: String?

            for dir in dirs {
                let candidate = AppPathMatcher.normalizePath("\(dir)/\(trimmed)")
                var isDir: ObjCBool = false
                guard fm.fileExists(atPath: candidate, isDirectory: &isDir), !isDir.boolValue else {
                    continue
                }
                if isProtectedPath(candidate, homeDirectory: homeDirectory) {
                    if matchedProtected == nil { matchedProtected = candidate }
                    continue
                }
                if !fm.isExecutableFile(atPath: candidate) {
                    if matchedNonExecutable == nil { matchedNonExecutable = candidate }
                    continue
                }
                if let symlinkTarget = AppPathMatcher.resolveSymlinkPath(candidate),
                   isProtectedPath(symlinkTarget, homeDirectory: homeDirectory) {
                    if matchedProtected == nil { matchedProtected = symlinkTarget }
                    continue
                }
                matchedExecutable = candidate
                break
            }

            if let matchedExecutable {
                resolvedPrimaryPath = matchedExecutable
            } else if let matchedProtected {
                return .failure(.protectedPath(matchedProtected))
            } else if let matchedNonExecutable {
                return .failure(.notExecutable(matchedNonExecutable))
            } else {
                return .failure(.notFound(trimmed))
            }
        }

        let extraPaths = collectExtraPaths(
            forExecutables: [resolvedPrimaryPath],
            containerDirectories: [],
            primaryPath: resolvedPrimaryPath,
            homeDirectory: homeDirectory
        )

        let rawFileName = (resolvedPrimaryPath as NSString).lastPathComponent
        let resolvedDisplayName: String
        if let customName {
            let cleanName = customName.trimmingCharacters(in: .whitespacesAndNewlines)
            resolvedDisplayName = cleanName.isEmpty ? rawFileName : cleanName
        } else {
            resolvedDisplayName = rawFileName
        }

        let binaryKind = inspectExecutable(at: resolvedPrimaryPath)
        let matchedNames = AppPathMatcher.processNamePrefixes(
            bundlePath: resolvedPrimaryPath,
            extraPaths: extraPaths,
            appName: resolvedDisplayName
        )

        let slugBase = slugify(resolvedDisplayName)
        let fallbackSlug = slugify(rawFileName)
        let finalSlug = slugBase.isEmpty ? (fallbackSlug.isEmpty ? "tool" : fallbackSlug) : slugBase

        return .success(DiscoveredCLITool(
            id: "custom:\(finalSlug)",
            presetID: nil,
            displayName: resolvedDisplayName,
            subtitle: "自定义命令行工具 (\(resolvedPrimaryPath))",
            symbolName: "terminal",
            isInstalled: true,
            primaryPath: resolvedPrimaryPath,
            extraPaths: extraPaths,
            binaryKind: binaryKind,
            matchedProcessNames: matchedNames,
            warningMessage: warningMessage(for: binaryKind)
        ))
    }

    // MARK: - Private Helpers

    private static func discoverPreset(
        _ preset: CLIToolPreset,
        homeDirectory: String,
        searchDirectories: [String],
        includeSystemCandidates: Bool
    ) -> DiscoveredCLITool {
        let fm = FileManager.default
        var candidateExecutables: [String] = []
        var seenCandidates = Set<String>()

        func considerExecutableCandidate(_ rawPath: String) {
            let expanded = expandHome(rawPath, homeDirectory: homeDirectory)
            guard !expanded.isEmpty,
                  expanded.hasPrefix("/"),
                  !isProtectedPath(expanded, homeDirectory: homeDirectory),
                  isExecutableFile(at: expanded) else {
                return
            }
            if let symlinkTarget = AppPathMatcher.resolveSymlinkPath(expanded),
               isProtectedPath(symlinkTarget, homeDirectory: homeDirectory) {
                return
            }
            if seenCandidates.insert(expanded).inserted {
                candidateExecutables.append(expanded)
            }
        }

        // 1. Check preset known candidate paths
        for candidate in preset.knownCandidatePaths {
            if !includeSystemCandidates && !candidate.hasPrefix("~") {
                continue
            }
            considerExecutableCandidate(candidate)
        }

        // 2. Check searchDirectories/<cmd>
        for dir in searchDirectories {
            for cmd in preset.commandNames {
                considerExecutableCandidate("\(dir)/\(cmd)")
            }
        }

        // 3. Collect existing version container directories
        var existingContainers: [String] = []
        var seenContainers = Set<String>()
        for containerTemplate in preset.versionContainerDirectories {
            let expandedContainer = expandHome(containerTemplate, homeDirectory: homeDirectory)
            guard !expandedContainer.isEmpty,
                  !isProtectedPath(expandedContainer, homeDirectory: homeDirectory) else {
                continue
            }
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: expandedContainer, isDirectory: &isDir), isDir.boolValue {
                if seenContainers.insert(expandedContainer).inserted {
                    existingContainers.append(expandedContainer)
                }
            }
        }

        // 4. Fallback: scan 1-2 levels inside version container directories if no binary was found yet
        if candidateExecutables.isEmpty {
            for container in existingContainers {
                for discovered in scanVersionContainer(container, commandNames: preset.commandNames) {
                    considerExecutableCandidate(discovered)
                }
            }
        }

        guard let primaryPath = candidateExecutables.first else {
            return DiscoveredCLITool(
                id: preset.id,
                presetID: preset.id,
                displayName: preset.displayName,
                subtitle: preset.subtitle,
                symbolName: preset.symbolName,
                isInstalled: false,
                primaryPath: "",
                extraPaths: [],
                binaryKind: .unknown,
                matchedProcessNames: [],
                warningMessage: nil
            )
        }

        let extraPaths = collectExtraPaths(
            forExecutables: candidateExecutables,
            containerDirectories: existingContainers,
            primaryPath: primaryPath,
            homeDirectory: homeDirectory
        )
        let binaryKind = inspectExecutable(at: primaryPath)
        let matchedNames = AppPathMatcher.processNamePrefixes(
            bundlePath: primaryPath,
            extraPaths: extraPaths,
            appName: preset.displayName
        )

        return DiscoveredCLITool(
            id: preset.id,
            presetID: preset.id,
            displayName: preset.displayName,
            subtitle: preset.subtitle,
            symbolName: preset.symbolName,
            isInstalled: true,
            primaryPath: primaryPath,
            extraPaths: extraPaths,
            binaryKind: binaryKind,
            matchedProcessNames: matchedNames,
            warningMessage: warningMessage(for: binaryKind)
        )
    }

    private static func scanVersionContainer(
        _ containerPath: String,
        commandNames: [String]
    ) -> [String] {
        let fm = FileManager.default
        let commandSet = Set(commandNames)
        guard let level1Entries = try? fm.contentsOfDirectory(atPath: containerPath) else {
            return []
        }

        // Sort descending with numeric awareness so newer versions (e.g. 2.1.340) come first
        let sortedLevel1 = level1Entries.sorted {
            $0.localizedStandardCompare($1) == .orderedDescending
        }

        var exactNamedMatches: [String] = []
        var versionBinaryMatches: [String] = []

        for entry1 in sortedLevel1 where !entry1.hasPrefix(".") {
            let path1 = AppPathMatcher.normalizePath("\(containerPath)/\(entry1)")
            var isDir1: ObjCBool = false
            guard fm.fileExists(atPath: path1, isDirectory: &isDir1) else { continue }

            if !isDir1.boolValue {
                if fm.isExecutableFile(atPath: path1) {
                    if commandSet.contains(entry1) {
                        exactNamedMatches.append(path1)
                    } else {
                        versionBinaryMatches.append(path1)
                    }
                }
                continue
            }

            // Level 2 inside version directory (e.g. .../claude/2.1.340/claude or .../0.174.0/bin/codex)
            guard let level2Entries = try? fm.contentsOfDirectory(atPath: path1) else { continue }
            let sortedLevel2 = level2Entries.sorted {
                $0.localizedStandardCompare($1) == .orderedDescending
            }
            for entry2 in sortedLevel2 where !entry2.hasPrefix(".") {
                let path2 = AppPathMatcher.normalizePath("\(path1)/\(entry2)")
                var isDir2: ObjCBool = false
                guard fm.fileExists(atPath: path2, isDirectory: &isDir2) else { continue }
                if !isDir2.boolValue {
                    if fm.isExecutableFile(atPath: path2), commandSet.contains(entry2) {
                        exactNamedMatches.append(path2)
                    }
                } else if entry2 == "bin", let binEntries = try? fm.contentsOfDirectory(atPath: path2) {
                    for binEntry in binEntries where commandSet.contains(binEntry) {
                        let binPath = AppPathMatcher.normalizePath("\(path2)/\(binEntry)")
                        if isExecutableFile(at: binPath) {
                            exactNamedMatches.append(binPath)
                        }
                    }
                }
            }
        }

        return exactNamedMatches + versionBinaryMatches
    }

    private static func collectExtraPaths(
        forExecutables executables: [String],
        containerDirectories: [String],
        primaryPath: String,
        homeDirectory: String
    ) -> [String] {
        var result: [String] = []
        var seen = Set<String>([primaryPath])

        func appendExtra(_ rawPath: String) {
            let norm = AppPathMatcher.normalizePath(rawPath)
            guard !norm.isEmpty,
                  norm.hasPrefix("/"),
                  !isProtectedPath(norm, homeDirectory: homeDirectory),
                  seen.insert(norm).inserted else {
                return
            }
            result.append(norm)
        }

        for executable in executables {
            appendExtra(executable)
            if let resolved = AppPathMatcher.resolveSymlinkPath(executable) {
                appendExtra(resolved)
                for container in stableContainerDirectories(for: resolved, homeDirectory: homeDirectory) {
                    appendExtra(container)
                }
            } else {
                for container in stableContainerDirectories(for: executable, homeDirectory: homeDirectory) {
                    appendExtra(container)
                }
            }
        }

        for container in containerDirectories {
            appendExtra(container)
        }

        return result
    }

    private static func stableContainerDirectories(
        for path: String,
        homeDirectory: String
    ) -> [String] {
        let normalized = AppPathMatcher.normalizePath(path)
        guard !normalized.isEmpty else { return [] }

        var containers: [String] = []
        let components = (normalized as NSString).pathComponents

        // Homebrew Cellar/<pkg> or Caskroom/<pkg>
        for marker in ["Cellar", "Caskroom"] {
            if let idx = components.firstIndex(of: marker), idx + 1 < components.count {
                let pkgComponents = Array(components[0...(idx + 1)])
                let dir = AppPathMatcher.normalizePath(NSString.path(withComponents: pkgComponents))
                if !isProtectedPath(dir, homeDirectory: homeDirectory) {
                    containers.append(dir)
                }
            }
        }

        // Self-updating standalone releases / versions directories (outside .app / .framework bundles)
        let lower = normalized.lowercased()
        if !lower.contains(".app/") && !lower.contains(".framework/") {
            for marker in ["releases", "versions"] {
                if let idx = components.firstIndex(of: marker), idx + 1 < components.count {
                    let containerComponents = Array(components[0...idx])
                    let dir = AppPathMatcher.normalizePath(NSString.path(withComponents: containerComponents))
                    if !isProtectedPath(dir, homeDirectory: homeDirectory) {
                        containers.append(dir)
                    }
                }
            }
        }

        return containers
    }

    private static func parseShebangInterpreter(from data: Data) -> String? {
        guard data.count >= 2, data[0] == 0x23, data[1] == 0x21 else {
            return nil
        }
        let bodyData = data.dropFirst(2)
        let firstLineData: Data
        if let newlineIdx = bodyData.firstIndex(where: { $0 == 0x0A || $0 == 0x0D }) {
            firstLineData = bodyData[..<newlineIdx]
        } else {
            firstLineData = Data(bodyData)
        }
        let line = String(decoding: firstLineData, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else { return nil }

        let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
        guard let first = tokens.first, !first.isEmpty else { return nil }
        let firstBase = (first as NSString).lastPathComponent

        if firstBase == "env" {
            for token in tokens.dropFirst() {
                if token.hasPrefix("-") || token.contains("=") {
                    continue
                }
                let interp = (token as NSString).lastPathComponent
                return interp.isEmpty ? nil : interp
            }
            return nil
        }

        return firstBase.isEmpty ? nil : firstBase
    }

    private static func warningMessage(for binaryKind: CLIToolBinaryKind) -> String? {
        switch binaryKind {
        case .script(let interpreter):
            return "检测到该工具为 \(interpreter) 脚本包装器；为避免影响其他命令行工具，已排除通用解释器进程名 \(interpreter)。若内部调用独立原生二进制，建议补充添加其子目录或可执行文件路径。"
        case .nativeMachO, .directory, .unknown:
            return nil
        }
    }

    private static func expandHome(_ path: String, homeDirectory: String) -> String {
        let trimmed = path.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let normalizedHome = AppPathMatcher.normalizePath(homeDirectory)
        if trimmed == "~" {
            return normalizedHome
        }
        if trimmed.hasPrefix("~/") {
            let suffix = String(trimmed.dropFirst(2))
            return AppPathMatcher.normalizePath("\(normalizedHome)/\(suffix)")
        }
        return AppPathMatcher.normalizePath(trimmed)
    }

    private static func isProtectedPath(_ path: String, homeDirectory: String) -> Bool {
        if AppPathMatcher.isProtectedSystemOrClashPath(path) {
            return true
        }
        let normalized = AppPathMatcher.normalizePath(path)
        let normalizedHome = AppPathMatcher.normalizePath(homeDirectory)
        if !normalizedHome.isEmpty {
            let sandboxHomeContainers: Set<String> = [
                normalizedHome,
                "\(normalizedHome)/.local",
                "\(normalizedHome)/.local/bin",
                "\(normalizedHome)/bin"
            ]
            if sandboxHomeContainers.contains(normalized) {
                return true
            }
        }
        return false
    }

    private static func isExecutableFile(at path: String) -> Bool {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir), !isDir.boolValue else {
            return false
        }
        return fm.isExecutableFile(atPath: path)
    }

    private static func slugify(_ value: String) -> String {
        let lower = value.lowercased()
        var scalars: [Character] = []
        var lastWasDash = false
        for ch in lower {
            if ch.isASCII && (ch.isLetter || ch.isNumber) {
                scalars.append(ch)
                lastWasDash = false
            } else if !lastWasDash && !scalars.isEmpty {
                scalars.append("-")
                lastWasDash = true
            }
        }
        while scalars.last == "-" {
            scalars.removeLast()
        }
        return String(scalars)
    }
}
