import Foundation
import CryptoKit
import Darwin
import os

/// 内置断网守护安装状态
public enum GuardianInstallationState: Equatable, Sendable {
    case notInstalled
    case installedUpToDate
    case updateRequired
    case bundledHelperMissing
}

/// 内置断网守护安装器错误
public enum GuardianInstallerError: Error, LocalizedError, Equatable, Sendable {
    case bundledDaemonMissing(String)
    case invalidPath(String)
    case stagingFailed(String)
    case checksumMismatch(file: String)
    case authorizationCancelledOrFailed(String)
    case launchFailed(String)

    public var errorDescription: String? {
        switch self {
        case .bundledDaemonMissing(let path):
            return "应用包内缺少 RouteGuardDaemon 二进制文件：\(path)"
        case .invalidPath(let path):
            return "不安全或非法的安装路径：\(path)"
        case .stagingFailed(let detail):
            return "暂存守护二进制文件失败：\(detail)"
        case .checksumMismatch(let file):
            return "暂存文件 SHA-256 校验不一致：\(file)"
        case .authorizationCancelledOrFailed(let detail):
            return "管理员授权取消或执行失败：\(detail)"
        case .launchFailed(let detail):
            return "启动内置断网守护进程失败：\(detail)"
        }
    }
}

/// 非驻留内置断网守护安装与生命周期管理器（严格遵循 R4 / 第 6.5 节 / 第 11 节）：
/// - 绝不安装 `/Library/LaunchDaemons` 后台常驻服务；安装与撤销时主动清理旧版残留 plist。
/// - 暂存到非 TCC `/tmp/routeguard-install-<uuid>` 并校验 SHA-256 后，仅触发单次管理员授权。
/// - 作为主应用的子进程启停（`--embedded --parent-pid <pid>`），退出时通过 IPC `shutdown` 优雅关闭。
public final class GuardianInstaller: Sendable {
    public struct Paths: Equatable, Sendable {
        public var embeddedDirectory: String
        public var installedDaemonPath: String
        public var installedMihomoPath: String
        public var daemonSocketPath: String
        public var guardianRuntimeDirectory: String
        public var legacyLaunchDaemonPlist: String
        public var stagingParentDirectory: String

        public init(
            embeddedDirectory: String = RouteGuardPaths.embeddedDirectory,
            installedDaemonPath: String = RouteGuardPaths.installedDaemonBinaryPath,
            installedMihomoPath: String = RouteGuardPaths.installedMihomoBinaryPath,
            daemonSocketPath: String = RouteGuardPaths.daemonSocketPath,
            guardianRuntimeDirectory: String = RouteGuardPaths.guardianRuntimeDirectory,
            legacyLaunchDaemonPlist: String = RouteGuardPaths.legacyLaunchDaemonPlist,
            stagingParentDirectory: String = "/tmp"
        ) {
            self.embeddedDirectory = embeddedDirectory
            self.installedDaemonPath = installedDaemonPath
            self.installedMihomoPath = installedMihomoPath
            self.daemonSocketPath = daemonSocketPath
            self.guardianRuntimeDirectory = guardianRuntimeDirectory
            self.legacyLaunchDaemonPlist = legacyLaunchDaemonPlist
            self.stagingParentDirectory = stagingParentDirectory
        }
    }

    public typealias AdminScriptRunner = @Sendable (_ shellScript: String) throws -> Void

    public let paths: Paths
    private let adminScriptRunner: AdminScriptRunner
    private let managedProcessLock = OSAllocatedUnfairLock<Process?>(initialState: nil)
    private let launchLock = NSLock()

    public init(
        paths: Paths = Paths(),
        adminScriptRunner: @escaping AdminScriptRunner = GuardianInstaller.defaultOSAScriptRunner
    ) {
        self.paths = paths
        self.adminScriptRunner = adminScriptRunner
    }

    // MARK: - Installation Status & Binary Update Detection

    public func isInstalled() -> Bool {
        FileManager.default.isExecutableFile(atPath: paths.installedDaemonPath)
    }

    /// 对比应用包内 `Contents/Helpers/RouteGuardDaemon`（及 `mihomo`）与已安装二进制的 SHA-256
    public func needsBinaryUpdate(bundleEnv: AppBundleEnvironment = AppBundleEnvironment()) -> Bool {
        guard isInstalled() else { return false }
        guard let bundledDaemon = bundleEnv.bundledDaemonURL else { return false }

        guard let bundledDaemonHash = try? Self.sha256Hex(ofFileAt: bundledDaemon.path),
              let installedDaemonHash = try? Self.sha256Hex(ofFileAt: paths.installedDaemonPath) else {
            return true
        }
        if bundledDaemonHash != installedDaemonHash {
            return true
        }

        if let bundledMihomo = bundleEnv.bundledMihomoURL {
            guard FileManager.default.fileExists(atPath: paths.installedMihomoPath),
                  let bundledMihomoHash = try? Self.sha256Hex(ofFileAt: bundledMihomo.path),
                  let installedMihomoHash = try? Self.sha256Hex(ofFileAt: paths.installedMihomoPath) else {
                return true
            }
            if bundledMihomoHash != installedMihomoHash {
                return true
            }
        }

        return false
    }

    public func installationState(bundleEnv: AppBundleEnvironment = AppBundleEnvironment()) -> GuardianInstallationState {
        guard bundleEnv.bundledDaemonURL != nil else {
            return isInstalled() ? .installedUpToDate : .bundledHelperMissing
        }
        guard isInstalled() else {
            return .notInstalled
        }
        return needsBinaryUpdate(bundleEnv: bundleEnv) ? .updateRequired : .installedUpToDate
    }

    // MARK: - Single-Prompt Embedded Installation (Zero LaunchDaemon)

    /// 将 `RouteGuardDaemon`（及可选 `mihomo`）暂存至非 TCC 临时目录，校验 SHA-256，
    /// 并经单次管理员授权安装为非驻留 `setuid` 二进制（同时清理遗留 LaunchDaemon plist）。
    public func installEmbeddedGuardian(from bundleEnv: AppBundleEnvironment = AppBundleEnvironment()) throws {
        guard let bundledDaemonURL = bundleEnv.bundledDaemonURL else {
            throw GuardianInstallerError.bundledDaemonMissing(
                URL(fileURLWithPath: bundleEnv.bundlePath)
                    .appendingPathComponent("Contents/Helpers/RouteGuardDaemon").path
            )
        }
        let bundledMihomoURL = bundleEnv.bundledMihomoURL

        try validateSafePath(paths.embeddedDirectory)
        try validateSafePath(paths.installedDaemonPath)
        try validateSafePath(paths.installedMihomoPath)
        try validateSafePath(paths.daemonSocketPath)
        try validateSafePath(paths.legacyLaunchDaemonPlist)
        try validateSafePath(paths.stagingParentDirectory)

        let fm = FileManager.default
        let stagingDir = URL(fileURLWithPath: paths.stagingParentDirectory)
            .appendingPathComponent("routeguard-install-\(UUID().uuidString)", isDirectory: true)

        do {
            try fm.createDirectory(
                at: stagingDir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
        } catch {
            throw GuardianInstallerError.stagingFailed(error.localizedDescription)
        }
        defer { try? fm.removeItem(at: stagingDir) }

        // 1. 暂存并校验 RouteGuardDaemon
        let sourceDaemonHash = try Self.sha256Hex(ofFileAt: bundledDaemonURL.path)
        let stagedDaemonURL = stagingDir.appendingPathComponent("RouteGuardDaemon")
        do {
            try fm.copyItem(at: bundledDaemonURL, to: stagedDaemonURL)
        } catch {
            throw GuardianInstallerError.stagingFailed("复制 RouteGuardDaemon 失败：\(error.localizedDescription)")
        }
        guard fm.fileExists(atPath: stagedDaemonURL.path),
              try Self.sha256Hex(ofFileAt: stagedDaemonURL.path) == sourceDaemonHash else {
            throw GuardianInstallerError.checksumMismatch(file: "RouteGuardDaemon")
        }

        // 2. 如应用包内包含 mihomo，一并暂存并校验 SHA-256
        var stagedMihomo: (url: URL, sha256: String)?
        if let bundledMihomoURL {
            let sourceMihomoHash = try Self.sha256Hex(ofFileAt: bundledMihomoURL.path)
            let stagedURL = stagingDir.appendingPathComponent("mihomo")
            do {
                try fm.copyItem(at: bundledMihomoURL, to: stagedURL)
            } catch {
                throw GuardianInstallerError.stagingFailed("复制 mihomo 失败：\(error.localizedDescription)")
            }
            guard fm.fileExists(atPath: stagedURL.path),
                  try Self.sha256Hex(ofFileAt: stagedURL.path) == sourceMihomoHash else {
                throw GuardianInstallerError.checksumMismatch(file: "mihomo")
            }
            stagedMihomo = (stagedURL, sourceMihomoHash)
        }

        // 3. 构造单次提权安装脚本（含安装前 SHA-256 复验、setuid 04750、原子替换、以及遗留 LaunchDaemon 清理）
        let script = buildInstallShellScript(
            stagedDaemonPath: stagedDaemonURL.path,
            daemonSHA256: sourceDaemonHash,
            stagedMihomo: stagedMihomo.map { ($0.url.path, $0.sha256) }
        )

        try adminScriptRunner(script)
    }

    // MARK: - Child Process Lifecycle (Non-Resident)

    /// 检查守护 Unix Domain Socket 文件是否已存在
    public func isSocketPresent() -> Bool {
        FileManager.default.fileExists(atPath: paths.daemonSocketPath)
    }

    /// 轮询等待守护 Unix Domain Socket 就绪（每 50ms 检查一次，超时返回 false）
    public func waitForSocketReady(timeoutSeconds: TimeInterval = 2.0) async -> Bool {
        if isSocketPresent() {
            return true
        }
        let deadline = Date().addingTimeInterval(max(0, timeoutSeconds))
        while Date() < deadline {
            if Task.isCancelled {
                return false
            }
            try? await Task.sleep(nanoseconds: 50_000_000)
            if isSocketPresent() {
                return true
            }
        }
        return isSocketPresent()
    }

    /// 若已安装，以主应用子进程方式启动 `RouteGuardDaemon --embedded --parent-pid <pid>`
    @discardableResult
    public func startDaemonIfInstalled(parentPID: pid_t = getpid()) throws -> Int32? {
        launchLock.lock()
        defer { launchLock.unlock() }

        if let existingPID = runningChildPID() {
            return existingPID
        }
        guard isInstalled() else {
            return nil
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: paths.installedDaemonPath)
        process.arguments = ["--embedded", "--parent-pid", String(parentPID)]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
        } catch {
            throw GuardianInstallerError.launchFailed(error.localizedDescription)
        }

        managedProcessLock.withLock { slot in
            slot = process
        }
        return process.processIdentifier
    }

    /// 返回当前由本安装器拉起且仍在运行的子守护进程 PID
    public func runningChildPID() -> Int32? {
        managedProcessLock.withLock { slot in
            guard let process = slot else { return nil }
            if process.isRunning {
                return process.processIdentifier
            }
            slot = nil
            return nil
        }
    }

    /// 主应用 `Cmd+Q` 退出或更新/撤销授权时经 IPC `shutdown` 优雅关闭守护子进程，避免对 setuid(0) 子进程阻塞等待
    public func stopDaemonGracefully(
        ipcClient: any GuardianIPCControlling,
        timeoutSeconds: TimeInterval = 5.0
    ) async {
        let effectiveTimeout = max(0.2, timeoutSeconds)
        let deadline = Date().addingTimeInterval(effectiveTimeout)

        await Self.runWithTimeout(seconds: effectiveTimeout) {
            try? await ipcClient.shutdown()
        }

        while Date() < deadline {
            if Task.isCancelled { break }
            let stillRunning = managedProcessLock.withLock { slot -> Bool in
                guard let process = slot else { return false }
                if !process.isRunning {
                    slot = nil
                    return false
                }
                return true
            }
            if !stillRunning {
                return
            }
            try? await Task.sleep(nanoseconds: 50_000_000) // 50ms
        }

        // 超时兜底：清空托管句柄以防阻塞后续拉起，best-effort 发送 SIGTERM（setuid(0) 进程可能 EPERM），
        // 并在最多 300ms 内异步轮询退出，严禁调用阻塞的 waitUntilExit()
        let remainingProcess: Process? = managedProcessLock.withLock { slot in
            let current = slot
            slot = nil
            return current
        }
        if let remainingProcess, remainingProcess.isRunning {
            remainingProcess.terminate()
            let terminateDeadline = Date().addingTimeInterval(0.3)
            while remainingProcess.isRunning && Date() < terminateDeadline {
                if Task.isCancelled { break }
                try? await Task.sleep(nanoseconds: 50_000_000) // 50ms
            }
        }
    }

    // MARK: - One-Click Revoke Authorization

    /// 一键撤销授权：先优雅关闭守护进程，再单次管理员授权彻底清理特权二进制、运行目录、Socket 与遗留 LaunchDaemon plist
    public func revokeAuthorization(ipcClient: (any GuardianIPCControlling)? = nil) async throws {
        try validateSafePath(paths.embeddedDirectory)
        try validateSafePath(paths.installedDaemonPath)
        try validateSafePath(paths.guardianRuntimeDirectory)
        try validateSafePath(paths.daemonSocketPath)
        try validateSafePath(paths.legacyLaunchDaemonPlist)

        if let ipcClient {
            await stopDaemonGracefully(ipcClient: ipcClient)
        }

        let script = buildRevokeShellScript()
        try adminScriptRunner(script)
    }

    // MARK: - Script Builders & Hashing

    /// 精确停止仍在运行的旧版 `RouteGuardDaemon` 进程（仅匹配 `paths.installedDaemonPath`）并清理残留 Unix Socket
    internal func stopInstalledDaemonSnippet() -> String {
        let qInstalledDaemon = Self.shellQuote(paths.installedDaemonPath)
        let qSocketPath = Self.shellQuote(paths.daemonSocketPath)

        return [
            "RG_TARGET_DAEMON=\(qInstalledDaemon)",
            "RG_DAEMON_PIDS=$(/bin/ps -axo pid=,args= | RG_TARGET=\"$RG_TARGET_DAEMON\" /usr/bin/awk '",
            "{",
            "  line = $0",
            "  sub(/^[[:space:]]+/, \"\", line)",
            "  if (match(line, /^[0-9]+[[:space:]]+/)) {",
            "    pid = substr(line, 1, RLENGTH)",
            "    sub(/[[:space:]]+$/, \"\", pid)",
            "    cmd = substr(line, RLENGTH + 1)",
            "    t = ENVIRON[\"RG_TARGET\"]",
            "    tlen = length(t)",
            "    if (substr(cmd, 1, tlen) == t) {",
            "      nextChar = substr(cmd, tlen + 1, 1)",
            "      if (nextChar == \"\" || nextChar == \" \") {",
            "        print pid",
            "      }",
            "    }",
            "  }",
            "}' || true)",
            "if [ -n \"$RG_DAEMON_PIDS\" ]; then",
            "  for pid in $RG_DAEMON_PIDS; do",
            "    /bin/kill -TERM \"$pid\" 2>/dev/null || true",
            "  done",
            "  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do",
            "    STILL_ALIVE=0",
            "    for pid in $RG_DAEMON_PIDS; do",
            "      if /bin/kill -0 \"$pid\" 2>/dev/null; then",
            "        STILL_ALIVE=1",
            "        break",
            "      fi",
            "    done",
            "    if [ \"$STILL_ALIVE\" -eq 0 ]; then",
            "      break",
            "    fi",
            "    /bin/sleep 0.1",
            "  done",
            "  for pid in $RG_DAEMON_PIDS; do",
            "    if /bin/kill -0 \"$pid\" 2>/dev/null; then",
            "      /bin/kill -KILL \"$pid\" 2>/dev/null || true",
            "    fi",
            "  done",
            "fi",
            "if [ -S \(qSocketPath) ]; then",
            "  /bin/rm -f \(qSocketPath)",
            "fi"
        ].joined(separator: "\n")
    }

    internal func buildInstallShellScript(
        stagedDaemonPath: String,
        daemonSHA256: String,
        stagedMihomo: (path: String, sha256: String)?
    ) -> String {
        let qEmbeddedDir = Self.shellQuote(paths.embeddedDirectory)
        let qStagedDaemon = Self.shellQuote(stagedDaemonPath)
        let qInstalledDaemon = Self.shellQuote(paths.installedDaemonPath)
        let qDaemonTmp = Self.shellQuote(paths.installedDaemonPath + ".new")
        let qLegacyPlist = Self.shellQuote(paths.legacyLaunchDaemonPlist)

        var lines: [String] = [
            "set -euo pipefail",
            // 先停止旧版 root RouteGuardDaemon 并清理残留 socket，防止覆盖后新守护 flock(daemon.lock) 冲突
            stopInstalledDaemonSnippet(),
            // 复验暂存二进制 SHA-256，防止 TOCTOU 篡改
            "ACTUAL_DAEMON_HASH=$(/usr/bin/shasum -a 256 \(qStagedDaemon) | /usr/bin/awk '{print $1}')",
            "[ \"$ACTUAL_DAEMON_HASH\" = \(Self.shellQuote(daemonSHA256)) ]",
            // 创建嵌入目录
            "/bin/mkdir -p \(qEmbeddedDir)",
            "/usr/sbin/chown root:admin \(qEmbeddedDir)",
            "/bin/chmod 0755 \(qEmbeddedDir)",
            // 安装 RouteGuardDaemon（root:admin, setuid 04750，原子替换）
            "/bin/cp -f \(qStagedDaemon) \(qDaemonTmp)",
            "/usr/sbin/chown root:admin \(qDaemonTmp)",
            "/bin/chmod 04750 \(qDaemonTmp)",
            "/bin/mv -f \(qDaemonTmp) \(qInstalledDaemon)"
        ]

        if let mihomo = stagedMihomo {
            let qStagedMihomo = Self.shellQuote(mihomo.path)
            let qInstalledMihomo = Self.shellQuote(paths.installedMihomoPath)
            let qMihomoTmp = Self.shellQuote(paths.installedMihomoPath + ".new")
            lines.append(contentsOf: [
                "ACTUAL_MIHOMO_HASH=$(/usr/bin/shasum -a 256 \(qStagedMihomo) | /usr/bin/awk '{print $1}')",
                "[ \"$ACTUAL_MIHOMO_HASH\" = \(Self.shellQuote(mihomo.sha256)) ]",
                "/bin/cp -f \(qStagedMihomo) \(qMihomoTmp)",
                "/usr/sbin/chown root:admin \(qMihomoTmp)",
                "/bin/chmod 0750 \(qMihomoTmp)",
                "/bin/mv -f \(qMihomoTmp) \(qInstalledMihomo)"
            ])
        }

        // 清理历史遗留 LaunchDaemon plist（绝不创建新的 LaunchDaemon）
        lines.append(contentsOf: [
            "if [ -f \(qLegacyPlist) ]; then",
            "  /bin/launchctl bootout system \(qLegacyPlist) 2>/dev/null || true",
            "  /bin/rm -f \(qLegacyPlist)",
            "fi"
        ])

        return lines.joined(separator: "\n")
    }

    internal func buildRevokeShellScript() -> String {
        let qEmbeddedDir = Self.shellQuote(paths.embeddedDirectory)
        let qRuntimeDir = Self.shellQuote(paths.guardianRuntimeDirectory)
        let qSocketPath = Self.shellQuote(paths.daemonSocketPath)
        let qLegacyPlist = Self.shellQuote(paths.legacyLaunchDaemonPlist)

        let lines: [String] = [
            "set -euo pipefail",
            stopInstalledDaemonSnippet(),
            "if [ -f \(qLegacyPlist) ]; then",
            "  /bin/launchctl bootout system \(qLegacyPlist) 2>/dev/null || true",
            "  /bin/rm -f \(qLegacyPlist)",
            "fi",
            "/bin/rm -rf \(qEmbeddedDir)",
            "/bin/rm -rf \(qRuntimeDir)",
            "/bin/rm -f \(qSocketPath)"
        ]
        return lines.joined(separator: "\n")
    }

    public static func sha256Hex(ofFileAt path: String) throws -> String {
        let url = URL(fileURLWithPath: path)
        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var hasher = SHA256()
        while true {
            let chunk = try handle.read(upToCount: 64 * 1024) ?? Data()
            if chunk.isEmpty { break }
            hasher.update(data: chunk)
        }
        let digest = hasher.finalize()
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    public static func defaultOSAScriptRunner(_ shellScript: String) throws {
        let tempScriptPath = "/tmp/routeguard-admin-\(UUID().uuidString).sh"
        let fd = Darwin.open(
            tempScriptPath,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode_t(0o700)
        )
        guard fd >= 0 else {
            let code = errno
            throw GuardianInstallerError.authorizationCancelledOrFailed(
                "创建临时提权脚本失败（errno=\(code): \(String(cString: strerror(code)))）"
            )
        }

        var fdClosed = false
        defer {
            if !fdClosed {
                _ = Darwin.close(fd)
            }
            _ = Darwin.unlink(tempScriptPath)
        }

        let normalizedScript = shellScript.hasSuffix("\n") ? shellScript : shellScript + "\n"
        let scriptData = Data(normalizedScript.utf8)
        try scriptData.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < rawBuffer.count {
                let written = Darwin.write(
                    fd,
                    baseAddress.advanced(by: totalWritten),
                    rawBuffer.count - totalWritten
                )
                if written < 0 {
                    if errno == EINTR { continue }
                    let code = errno
                    throw GuardianInstallerError.authorizationCancelledOrFailed(
                        "写入临时提权脚本失败（errno=\(code): \(String(cString: strerror(code)))）"
                    )
                }
                totalWritten += written
            }
        }

        if Darwin.close(fd) != 0 {
            let code = errno
            fdClosed = true
            throw GuardianInstallerError.authorizationCancelledOrFailed(
                "关闭临时提权脚本失败（errno=\(code): \(String(cString: strerror(code)))）"
            )
        }
        fdClosed = true

        let appleScript = "do shell script \"/bin/bash \" & quoted form of \"\(tempScriptPath)\" with administrator privileges with prompt \"RouteFence 需要管理员权限以安装或更新内置围栏守护组件\""

        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        process.arguments = ["-e", appleScript]

        let stderrPipe = Pipe()
        process.standardOutput = FileHandle.nullDevice
        process.standardError = stderrPipe

        do {
            try process.run()
        } catch {
            throw GuardianInstallerError.authorizationCancelledOrFailed(error.localizedDescription)
        }

        let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()

        guard process.terminationStatus == 0 else {
            let message = String(decoding: errData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if message.contains("-128") {
                throw GuardianInstallerError.authorizationCancelledOrFailed("用户取消授权：\(message)")
            }
            throw GuardianInstallerError.authorizationCancelledOrFailed(
                message.isEmpty ? "退出码 \(process.terminationStatus)" : message
            )
        }
    }

    private static func runWithTimeout(
        seconds: TimeInterval,
        operation: @escaping @Sendable () async -> Void
    ) async {
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let resumed = OSAllocatedUnfairLock(initialState: false)
            let resumeOnce: @Sendable () -> Void = {
                let shouldResume = resumed.withLock { flag -> Bool in
                    if flag { return false }
                    flag = true
                    return true
                }
                if shouldResume {
                    continuation.resume()
                }
            }

            let opTask = Task {
                await operation()
                resumeOnce()
            }
            Task {
                let ns = UInt64(max(0, seconds) * 1_000_000_000)
                try? await Task.sleep(nanoseconds: ns)
                opTask.cancel()
                resumeOnce()
            }
        }
    }

    private func validateSafePath(_ path: String) throws {
        guard path.hasPrefix("/"),
              path.count > 1,
              !path.contains("\0"),
              !path.contains("\n"),
              !path.contains("\r") else {
            throw GuardianInstallerError.invalidPath(path)
        }
    }

    private static func shellQuote(_ value: String) -> String {
        "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }
}
