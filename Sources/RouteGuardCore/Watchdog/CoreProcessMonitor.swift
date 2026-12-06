import Foundation

/// 识别到的 Clash / Mihomo 内核进程类别
public enum ClashCoreClientKind: String, Codable, Equatable, Hashable, Sendable {
    case flClash = "flclash"
    case clashVerge = "clash_verge"
    case mihomo = "mihomo"
    case routeGuardEmbedded = "routeguard_embedded"
}

/// 通过 `ps` 检测到的内核进程信息
public struct CoreProcessInfo: Equatable, Hashable, Sendable {
    public let pid: Int32
    public let command: String
    public let clientKind: ClashCoreClientKind

    public init(pid: Int32, command: String, clientKind: ClashCoreClientKind) {
        self.pid = pid
        self.command = command
        self.clientKind = clientKind
    }

    public var isEmbeddedGuardian: Bool {
        clientKind == .routeGuardEmbedded
    }
}

/// 监测外部 Clash / Mihomo 内核进程，严格区分 RouteGuard 自带内置守护 `mihomo`。
public struct CoreProcessMonitor: Sendable {
    public typealias CommandRunner = @Sendable (_ executable: String, _ arguments: [String]) throws -> String

    private let runner: CommandRunner

    public init(runner: @escaping CommandRunner = CoreProcessMonitor.defaultPSRunner) {
        self.runner = runner
    }

    /// 默认仅返回外部 Clash / Mihomo 内核进程；设置 `includeEmbedded = true` 时同时返回内置守护 `mihomo`
    public func detectCoreProcesses(includeEmbedded: Bool = false) -> [CoreProcessInfo] {
        guard let output = try? runner("/bin/ps", ["-axo", "pid=,args="]) else {
            return []
        }
        return Self.parsePSOutput(output, includeEmbedded: includeEmbedded)
    }

    /// 返回包含外部客户端与内置守护在内的全部内核进程
    public func detectAllCoreProcesses() -> [CoreProcessInfo] {
        detectCoreProcesses(includeEmbedded: true)
    }

    /// 是否检测到至少一个外部 Clash / Mihomo 客户端内核正在运行
    public func hasRunningExternalCore() -> Bool {
        !detectCoreProcesses(includeEmbedded: false).isEmpty
    }

    /// 解析 `ps -axo pid=,args=` 输出为结构化 `[CoreProcessInfo]`
    public static func parsePSOutput(_ output: String, includeEmbedded: Bool = false) -> [CoreProcessInfo] {
        var results: [CoreProcessInfo] = []

        for rawLine in output.split(whereSeparator: \.isNewline) {
            let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty else { continue }

            guard let spaceIdx = trimmed.firstIndex(where: { $0 == " " || $0 == "\t" }) else {
                continue
            }
            let pidString = String(trimmed[..<spaceIdx])
            guard let pid = Int32(pidString), pid > 0 else { continue }

            let command = trimmed[spaceIdx...].trimmingCharacters(in: .whitespaces)
            guard !command.isEmpty else { continue }

            guard let kind = classifyCommand(command) else { continue }
            if !includeEmbedded && kind == .routeGuardEmbedded {
                continue
            }

            results.append(CoreProcessInfo(pid: pid, command: command, clientKind: kind))
        }

        return results.sorted { $0.pid < $1.pid }
    }

    /// 识别命令行对应的内核类型；非内核进程返回 `nil`
    public static func classifyCommand(_ command: String) -> ClashCoreClientKind? {
        let executable = extractExecutablePath(from: command)
        guard !executable.isEmpty else { return nil }

        let executableLower = executable.lowercased()
        let basenameLower = (executableLower as NSString).lastPathComponent
        let commandLower = command.lowercased()

        // 1. 优先识别 RouteGuard 自带内置守护 mihomo（绝不误判为外部 VPN 内核）
        if basenameLower == "guard-mihomo" {
            return .routeGuardEmbedded
        }
        if basenameLower == "mihomo" {
            let embeddedPathLower = RouteGuardPaths.installedMihomoBinaryPath.lowercased()
            let runtimeDirLower = RouteGuardPaths.guardianRuntimeDirectory.lowercased()
            if executableLower == embeddedPathLower
                || executableLower.contains("/routeguard/embedded/mihomo")
                || executableLower.contains("routeguard.app/contents/helpers/mihomo")
                || commandLower.contains("guard-mihomo")
                || commandLower.contains(runtimeDirLower) {
                return .routeGuardEmbedded
            }
        }

        // 2. FlClash 内核
        if basenameLower == "flclashcore" {
            return .flClash
        }
        if basenameLower == "mihomo" && (executableLower.contains("flclash.app") || executableLower.contains("com.follow.clash")) {
            return .flClash
        }

        // 3. Clash Verge Rev 内核
        if basenameLower == "verge-mihomo"
            || basenameLower == "verge-mihomo-alpha"
            || basenameLower == "clash-verge" {
            return .clashVerge
        }
        if basenameLower == "mihomo" && (executableLower.contains("clash verge") || executableLower.contains("clash-verge")) {
            return .clashVerge
        }

        // 4. 通用外部 Mihomo 内核
        if basenameLower == "mihomo" {
            return .mihomo
        }

        return nil
    }

    /// 从可能包含空格（如 `/Applications/Clash Verge.app/...` 或 `/Library/Application Support/...`）的命令行提取可执行文件路径
    private static func extractExecutablePath(from command: String) -> String {
        let trimmed = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }

        if trimmed.hasPrefix("/") {
            var cutIndex = trimmed.endIndex
            for marker in [" -", " /", "\t"] {
                if let range = trimmed.range(of: marker), range.lowerBound < cutIndex {
                    cutIndex = range.lowerBound
                }
            }
            return String(trimmed[..<cutIndex]).trimmingCharacters(in: .whitespaces)
        } else {
            if let spaceIdx = trimmed.firstIndex(where: { $0 == " " || $0 == "\t" }) {
                return String(trimmed[..<spaceIdx])
            }
            return trimmed
        }
    }

    public static func defaultPSRunner(executable: String, arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments

        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice

        try process.run()
        let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        return String(decoding: data, as: UTF8.self)
    }
}
