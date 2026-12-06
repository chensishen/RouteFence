import Foundation
import Darwin
import RouteGuardCore

enum GuardianDaemonError: Error, LocalizedError {
    case unsafeRuntimeDirectory(String)
    case runtimeDirectoryCreateFailed(String, Int32)
    case unsafeFilePath(String)
    case fileWriteFailed(String, Int32)
    case mihomoBinaryMissing(String)

    var errorDescription: String? {
        switch self {
        case .unsafeRuntimeDirectory(let path):
            return "Refusing unsafe runtime directory (symlink or non-directory): \(path)"
        case .runtimeDirectoryCreateFailed(let path, let err):
            return "Failed to create runtime directory \(path): errno \(err)"
        case .unsafeFilePath(let path):
            return "Refusing to write through symlink or unsafe path: \(path)"
        case .fileWriteFailed(let path, let err):
            return "Failed to write secure file \(path): errno \(err)"
        case .mihomoBinaryMissing(let path):
            return "Embedded mihomo binary not found at \(path)"
        }
    }
}

/// 内置无 VPN 断网守护核心引擎（管理运行时目录、配置文件、嵌入式 mihomo、非冲突路由与 Fail-Safe 兜底）
final class GuardianDaemon: @unchecked Sendable {
    private enum MihomoMode: Equatable {
        case stopped
        case idle
        case active
    }

    let runtimeDirectory: String
    let mihomoBinaryPath: String
    private let routeController: RouteController
    private let engineQueue = DispatchQueue(label: "com.routeguard.daemon.engine", qos: .userInitiated)
    private let controllerSecret: String

    private var currentConfig: GuardianConfig?
    private var currentState: GuardianState = .paused
    private var mihomoProcess: Process?
    private var mihomoMode: MihomoMode = .stopped
    private var expectingMihomoTermination = false
    private var lastWrittenRulesContent: String?
    private var lastWrittenActiveConfigContent: String?
    private var lastWrittenIdleConfigContent: String?
    private var lastError: String?
    private var tunActive = false
    private var routesInstalled = false
    private var ipv6RoutesInstalled = false
    private var updatedAt = Date()
    private var suppressRouteEventsUntil = Date.distantPast
    private var isShuttingDown = false

    private var routeMonitor: KernelRouteMonitor?
    private var reconcileTimer: DispatchSourceTimer?
    private let onShutdownComplete: @Sendable () -> Void

    private var configJSONPath: String { "\(runtimeDirectory)/guard-config.json" }
    private var managedAppsRulesPath: String { "\(runtimeDirectory)/guard-managed-apps.yaml" }
    private var activeMihomoConfigPath: String { "\(runtimeDirectory)/guard-mihomo-active.yaml" }
    private var idleMihomoConfigPath: String { "\(runtimeDirectory)/guard-mihomo-idle.yaml" }

    init(
        runtimeDirectory: String = RouteGuardPaths.guardianRuntimeDirectory,
        mihomoBinaryPath: String = GuardianDaemon.resolveDefaultMihomoPath(),
        routeController: RouteController = RouteController(),
        onShutdownComplete: @escaping @Sendable () -> Void = {}
    ) {
        self.runtimeDirectory = runtimeDirectory
        self.mihomoBinaryPath = mihomoBinaryPath
        self.routeController = routeController
        self.controllerSecret = GuardianConfigGenerator.generateRandomSecret()
        self.onShutdownComplete = onShutdownComplete
    }

    static func resolveDefaultMihomoPath() -> String {
        if FileManager.default.isExecutableFile(atPath: RouteGuardPaths.installedMihomoBinaryPath) {
            return RouteGuardPaths.installedMihomoBinaryPath
        }
        let execDir = URL(fileURLWithPath: CommandLine.arguments.first ?? "")
            .resolvingSymlinksInPath()
            .deletingLastPathComponent()
        let sibling = execDir.appendingPathComponent("mihomo").path
        if FileManager.default.isExecutableFile(atPath: sibling) {
            return sibling
        }
        return RouteGuardPaths.installedMihomoBinaryPath
    }

    /// 初始化安全运行目录、启动 PF_ROUTE 监听与周期对账定时器
    func start() throws {
        try engineQueue.sync {
            try prepareRuntimeDirectory()

            // 启动前先清理可能残留的孤儿守护路由或孤儿 mihomo 进程
            routeController.disengageAllRoutes()
            cleanupOrphanGuardianMihomoIfNeeded()

            // 预生成 idle 配置（0600）
            let idleYAML = GuardianConfigGenerator.generateIdleMihomoConfig(secret: controllerSecret)
            try writeSecureFileIfChanged(
                content: idleYAML,
                to: idleMihomoConfigPath,
                cached: &lastWrittenIdleConfigContent
            )

            // 启动 PF_ROUTE 内核路由监听（毫秒级 fast-path）
            let monitor = KernelRouteMonitor { [weak self] event in
                self?.handleKernelRouteEvent(event)
            }
            do {
                try monitor.start()
                self.routeMonitor = monitor
            } catch {
                self.lastError = "KernelRouteMonitor start failed: \(error.localizedDescription)"
            }

            // 启动 1.5s 周期对账定时器（作为 PF_ROUTE 的可靠兜底）
            let timer = DispatchSource.makeTimerSource(queue: engineQueue)
            timer.schedule(deadline: .now() + .milliseconds(1500), repeating: .milliseconds(1500), leeway: .milliseconds(100))
            timer.setEventHandler { [weak self] in
                self?.reconcileLocked(trigger: "periodic-timer")
            }
            timer.resume()
            self.reconcileTimer = timer
        }
    }

    /// 处理来自 UnixIPCServer 的请求（配置已在 IPC 边界消毒）
    func handleIPCRequest(_ request: GuardianIPCRequest) -> GuardianIPCResponse {
        engineQueue.sync {
            switch request.command {
            case .syncConfig(let rawConfig):
                let sanitized = rawConfig.sanitized()
                return handleSyncConfigLocked(requestID: request.requestID, config: sanitized)

            case .status:
                return GuardianIPCResponse(
                    requestID: request.requestID,
                    ok: true,
                    status: buildStatusLocked()
                )

            case .flushDNS:
                routeController.flushSystemDNSCache()
                updatedAt = Date()
                return GuardianIPCResponse(
                    requestID: request.requestID,
                    ok: true,
                    status: buildStatusLocked()
                )

            case .shutdown:
                performShutdownLocked()
                let response = GuardianIPCResponse(
                    requestID: request.requestID,
                    ok: true,
                    status: buildStatusLocked()
                )
                let callback = self.onShutdownComplete
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + .milliseconds(50)) {
                    callback()
                }
                return response
            }
        }
    }

    /// 供信号处理 / 父进程退出监听调用的优雅停机入口
    func shutdownAndCleanUp() {
        engineQueue.sync {
            performShutdownLocked()
        }
    }

    // MARK: - Runtime Directory & Secure File I/O

    /// 启动时通过 `lstat` 严格防止符号链接劫持，确保 `/var/run/routeguard-guardian` 为 `root:0700`
    func prepareRuntimeDirectory() throws {
        var st = stat()
        if Darwin.lstat(runtimeDirectory, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            guard fileType == S_IFDIR else {
                throw GuardianDaemonError.unsafeRuntimeDirectory(runtimeDirectory)
            }
        } else {
            guard errno == ENOENT else {
                throw GuardianDaemonError.runtimeDirectoryCreateFailed(runtimeDirectory, errno)
            }
            guard Darwin.mkdir(runtimeDirectory, 0o700) == 0 else {
                throw GuardianDaemonError.runtimeDirectoryCreateFailed(runtimeDirectory, errno)
            }
            // 创建后再次 lstat 验证，防止 TOCTOU 竞争
            var verifySt = stat()
            guard Darwin.lstat(runtimeDirectory, &verifySt) == 0,
                  (verifySt.st_mode & S_IFMT) == S_IFDIR else {
                throw GuardianDaemonError.unsafeRuntimeDirectory(runtimeDirectory)
            }
        }

        if geteuid() == 0 {
            _ = Darwin.chown(runtimeDirectory, 0, 0)
        }
        _ = Darwin.chmod(runtimeDirectory, 0o700)
    }

    @discardableResult
    private func writeSecureFileIfChanged(
        content: String,
        to path: String,
        cached: inout String?
    ) throws -> Bool {
        if cached == content, FileManager.default.fileExists(atPath: path) {
            return false
        }
        if let existingData = FileManager.default.contents(atPath: path),
           let existingText = String(data: existingData, encoding: .utf8),
           existingText == content {
            cached = content
            return false
        }

        try writeSecureFile(Data(content.utf8), to: path)
        cached = content
        return true
    }

    /// 使用 `O_NOFOLLOW | O_CLOEXEC` + 临时文件原子替换写入 `0600` 文件，杜绝符号链接劫持
    private func writeSecureFile(_ data: Data, to path: String) throws {
        var existingSt = stat()
        if Darwin.lstat(path, &existingSt) == 0 {
            let fileType = existingSt.st_mode & S_IFMT
            guard fileType == S_IFREG else {
                throw GuardianDaemonError.unsafeFilePath(path)
            }
        }

        let tempPath = "\(path).tmp.\(UUID().uuidString)"
        let fd = Darwin.open(
            tempPath,
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            0o600
        )
        guard fd >= 0 else {
            throw GuardianDaemonError.fileWriteFailed(tempPath, errno)
        }

        var writeError: Int32 = 0
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var total = 0
            while total < rawBuf.count {
                let n = Darwin.write(fd, base.advanced(by: total), rawBuf.count - total)
                if n < 0 {
                    if errno == EINTR { continue }
                    writeError = errno
                    break
                }
                total += n
            }
        }

        _ = Darwin.fchmod(fd, 0o600)
        if geteuid() == 0 {
            _ = Darwin.fchown(fd, 0, 0)
        }
        Darwin.close(fd)

        if writeError != 0 {
            _ = Darwin.unlink(tempPath)
            throw GuardianDaemonError.fileWriteFailed(path, writeError)
        }

        guard Darwin.rename(tempPath, path) == 0 else {
            let err = errno
            _ = Darwin.unlink(tempPath)
            throw GuardianDaemonError.fileWriteFailed(path, err)
        }
        _ = Darwin.chmod(path, 0o600)
    }

    // MARK: - Reconciliation & State Machine

    private func handleSyncConfigLocked(requestID: String, config: GuardianConfig) -> GuardianIPCResponse {
        guard !isShuttingDown else {
            return GuardianIPCResponse(requestID: requestID, ok: false, error: "Daemon is shutting down")
        }

        let previousConfig = currentConfig
        currentConfig = config

        // 持久化 guard-config.json (0600)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        if let jsonData = try? encoder.encode(config) {
            try? writeSecureFile(jsonData, to: configJSONPath)
        }

        reconcileLocked(
            trigger: "ipc-sync",
            isConfigSync: true,
            previousConfigBeforeSync: previousConfig
        )

        return GuardianIPCResponse(
            requestID: requestID,
            ok: true,
            status: buildStatusLocked()
        )
    }

    private func handleKernelRouteEvent(_ event: KernelRouteEvent) {
        engineQueue.async { [weak self] in
            guard let self else { return }
            guard !self.isShuttingDown else { return }

            if Date() < self.suppressRouteEventsUntil {
                // 绝不因抑制窗口忽略真实的 Clash TUN 离线事件（RTM_DELADDR / RTM_IFINFO 等）：
                // 若围栏启用且当前未处于阻断态，一旦实时 Clash TUN 消失必须立刻接管阻断。
                let protectionActive = (self.currentConfig?.masterEnabled == true)
                    && !(self.currentConfig?.enabledApps.isEmpty ?? true)
                let liveClashTUNMissing = protectionActive
                    && self.currentState != .blocking
                    && !TUNInterfaceInspector.isTUNInterfaceActive()
                if !liveClashTUNMissing {
                    return
                }
            }
            self.reconcileLocked(trigger: "pf_route:\(event.rawValue)")
        }
    }

    private func reconcileLocked(
        trigger: String,
        isConfigSync: Bool = false,
        previousConfigBeforeSync: GuardianConfig? = nil
    ) {
        guard !isShuttingDown, let config = currentConfig else { return }

        let previousConfigForDecision: GuardianConfig? = isConfigSync
            ? previousConfigBeforeSync
            : config
        let liveTUNActive = TUNInterfaceInspector.isTUNInterfaceActive()

        let decision = GuardianDecisionEngine.evaluate(
            previousState: currentState,
            previousConfig: previousConfigForDecision,
            nextConfig: config,
            liveTUNActive: liveTUNActive
        )

        // 先按需更新 guard-managed-apps.yaml（内容不变则不写盘，防止无规则重载窗口）
        let rulesYAML = GuardianConfigGenerator.generateManagedAppsRulesYAML(config: config)
        var rulesChanged = false
        do {
            rulesChanged = try writeSecureFileIfChanged(
                content: rulesYAML,
                to: managedAppsRulesPath,
                cached: &lastWrittenRulesContent
            )
        } catch {
            lastError = error.localizedDescription
        }

        // 按需更新 guard-mihomo-active.yaml
        let activeYAML = GuardianConfigGenerator.generateActiveMihomoConfig(
            config: config,
            rulesFilePath: managedAppsRulesPath,
            secret: controllerSecret
        )
        var activeConfigChanged = false
        do {
            activeConfigChanged = try writeSecureFileIfChanged(
                content: activeYAML,
                to: activeMihomoConfigPath,
                cached: &lastWrittenActiveConfigContent
            )
        } catch {
            lastError = error.localizedDescription
        }

        let previousState = currentState

        switch decision.targetState {
        case .paused:
            transitionToPausedLocked(
                wasBlocking: previousState == .blocking,
                shouldFlushDNS: decision.shouldFlushDNS
            )

        case .yieldedToVPN:
            transitionToYieldedLocked(
                wasBlocking: previousState == .blocking,
                shouldFlushDNS: decision.shouldFlushDNS
            )

        case .blocking:
            transitionToBlockingLocked(
                trigger: trigger,
                wasAlreadyBlocking: previousState == .blocking,
                rulesChanged: rulesChanged,
                activeConfigChanged: activeConfigChanged,
                shouldFlushDNS: decision.shouldFlushDNS
            )
        }

        updatedAt = Date()
    }

    private func transitionToPausedLocked(wasBlocking: Bool, shouldFlushDNS: Bool) {
        let needsRouteCleanup = wasBlocking
            || routesInstalled
            || routeController.hasInstalledIPv4Routes
            || routeController.hasInstalledIPv6Routes
            || tunActive

        if needsRouteCleanup {
            suppressRouteEventsUntil = Date().addingTimeInterval(0.25)
            routeController.disengageAllRoutes()
            suppressRouteEventsUntil = Date().addingTimeInterval(0.15)
        }
        routesInstalled = false
        ipv6RoutesInstalled = false
        tunActive = false

        stopMihomoLocked()
        currentState = .paused
        lastError = nil

        if shouldFlushDNS || wasBlocking {
            routeController.flushSystemDNSCache()
        }
    }

    private func transitionToYieldedLocked(wasBlocking: Bool, shouldFlushDNS: Bool) {
        let needsRouteCleanup = wasBlocking
            || routesInstalled
            || routeController.hasInstalledIPv4Routes
            || routeController.hasInstalledIPv6Routes
            || tunActive

        if needsRouteCleanup {
            suppressRouteEventsUntil = Date().addingTimeInterval(0.25)
            routeController.disengageAllRoutes()
            suppressRouteEventsUntil = Date().addingTimeInterval(0.15)
        }
        routesInstalled = false
        ipv6RoutesInstalled = false
        tunActive = false

        // VPN 正常时守护 mihomo 保持 IDLE（tun.enable: false, dns.enable: false）零干预
        ensureMihomoModeLocked(.idle)
        currentState = .yieldedToVPN
        lastError = nil

        if shouldFlushDNS || wasBlocking {
            routeController.flushSystemDNSCache()
        }
    }

    private func transitionToBlockingLocked(
        trigger: String,
        wasAlreadyBlocking: Bool,
        rulesChanged: Bool,
        activeConfigChanged: Bool,
        shouldFlushDNS: Bool
    ) {
        let mihomoAlive = mihomoProcess?.isRunning == true
        var guardianUTUN: String?

        if wasAlreadyBlocking && mihomoAlive && mihomoMode == .active {
            // 已在阻断态且 mihomo 存活：避免整包重启造成无规则窗口
            if activeConfigChanged {
                if !reloadMihomoConfigViaController(configPath: activeMihomoConfigPath) {
                    // 回退重启
                    startMihomoLocked(mode: .active, configPath: activeMihomoConfigPath)
                }
            } else if rulesChanged {
                if !refreshManagedAppsRuleProviderViaController() {
                    startMihomoLocked(mode: .active, configPath: activeMihomoConfigPath)
                }
            }
            guardianUTUN = waitForGuardianTUNLocked(timeoutSeconds: 3.5)
        } else if mihomoAlive && mihomoMode == .idle {
            // 极速快路径：嵌入式 mihomo 已在 IDLE 热备，优先通过 PUT /configs?force=true 热切至 ACTIVE，
            // 最小化 Clash 切换或掉线时的守护接管窗口；若热切未能在 0.8s 内拉起守护 utun 则自动回退重启。
            if reloadMihomoConfigViaController(configPath: activeMihomoConfigPath) {
                mihomoMode = .active
                guardianUTUN = waitForGuardianTUNLocked(timeoutSeconds: 0.8)
            }
            if guardianUTUN == nil {
                startMihomoLocked(mode: .active, configPath: activeMihomoConfigPath)
                guardianUTUN = waitForGuardianTUNLocked(timeoutSeconds: 3.5)
            }
        } else {
            // 从 paused / stopped / 崩溃恢复进入 ACTIVE 阻断态
            startMihomoLocked(mode: .active, configPath: activeMihomoConfigPath)
            guardianUTUN = waitForGuardianTUNLocked(timeoutSeconds: 3.5)
        }

        // 等待守护 TUN (198.20.0.1) 就绪
        guard let activeGuardianUTUN = guardianUTUN else {
            // Fail-Safe：守护 TUN 启动失败时立即卸载全部覆盖路由并刷新 DNS，绝不连带影响围栏外应用
            failSafeDisengageLocked(reason: "Guardian TUN failed to become active within timeout; routes disengaged for fail-safe")
            return
        }

        // 确保 mihomo 在等待期间未崩溃退出
        guard mihomoProcess?.isRunning == true else {
            failSafeDisengageLocked(reason: "Embedded mihomo exited before route engagement; routes disengaged for fail-safe")
            return
        }

        tunActive = true

        // 安装或修复非冲突 +1 bit 拆分覆盖路由：
        // 1) 尚未安装或刚切入 blocking
        // 2) 守护 utun 接口名变动（例如重载后 utun4 -> utun5）
        // 3) 宿主机非 TUN IPv6 默认路由出现/消失导致 IPv6 覆盖路由需同步
        // 4) PF_ROUTE / 周期对账发现内核路由表中有守护路由丢失或指向异常接口
        let interfaceChanged = routeController.installedInterfaceName != activeGuardianUTUN
        let needsIPv6Sync = wasAlreadyBlocking && routesInstalled
            && (routeController.hasNonTUNIPv6DefaultRoute() != ipv6RoutesInstalled)
        let shouldAuditKernelRoutes = wasAlreadyBlocking && routesInstalled && !interfaceChanged
            && (trigger.hasPrefix("pf_route:") || trigger == "periodic-timer")
        let routesMissingInKernel = shouldAuditKernelRoutes
            && !routeController.areIPv4OverrideRoutesIntact(interfaceName: activeGuardianUTUN)

        if !routesInstalled || !wasAlreadyBlocking || interfaceChanged || needsIPv6Sync || routesMissingInKernel {
            suppressRouteEventsUntil = Date().addingTimeInterval(0.4)
            let outcome = routeController.installOverrideRoutes(
                interfaceName: activeGuardianUTUN,
                preferChangeFirst: routesInstalled && interfaceChanged
            )
            suppressRouteEventsUntil = Date().addingTimeInterval(0.2)
            if outcome.ipv4Installed {
                routesInstalled = true
                ipv6RoutesInstalled = outcome.ipv6Installed
                currentState = .blocking
                lastError = outcome.failedCIDRs.isEmpty
                    ? nil
                    : "IPv6 override route partial failure: \(outcome.failedCIDRs.joined(separator: ", "))"
            } else {
                failSafeDisengageLocked(
                    reason: "Failed to install override routes (\(outcome.failedCIDRs.joined(separator: ", "))); disengaged for fail-safe"
                )
                return
            }
        } else {
            currentState = .blocking
        }

        if shouldFlushDNS {
            routeController.flushSystemDNSCache()
        }
    }

    private func failSafeDisengageLocked(reason: String) {
        suppressRouteEventsUntil = Date().addingTimeInterval(0.25)
        routeController.disengageAllRoutes()
        suppressRouteEventsUntil = Date().addingTimeInterval(0.15)
        routeController.flushSystemDNSCache()
        stopMihomoLocked()
        routesInstalled = false
        ipv6RoutesInstalled = false
        tunActive = false
        currentState = .paused
        lastError = reason
    }

    private func performShutdownLocked() {
        guard !isShuttingDown else { return }
        isShuttingDown = true

        reconcileTimer?.cancel()
        reconcileTimer = nil

        routeMonitor?.stop()
        routeMonitor = nil

        let wasBlocking = (currentState == .blocking || routesInstalled)
        routeController.disengageAllRoutes()
        stopMihomoLocked()

        routesInstalled = false
        ipv6RoutesInstalled = false
        tunActive = false
        currentState = .paused

        if wasBlocking {
            routeController.flushSystemDNSCache()
        }
        updatedAt = Date()
    }

    // MARK: - Embedded mihomo Lifecycle & 401 Orphan Cleanup

    private func ensureMihomoModeLocked(_ mode: MihomoMode) {
        switch mode {
        case .stopped:
            stopMihomoLocked()
        case .idle:
            if mihomoProcess?.isRunning == true && mihomoMode == .idle {
                return
            }
            guard FileManager.default.isExecutableFile(atPath: mihomoBinaryPath) else {
                stopMihomoLocked()
                return
            }
            if mihomoProcess?.isRunning == true && mihomoMode == .active {
                // 优先热切 ACTIVE -> IDLE 并验证守护 utun 彻底消失；若未在 0.6s 内卸载则回退重启
                if reloadMihomoConfigViaController(configPath: idleMihomoConfigPath),
                   waitForGuardianTUNDisappearLocked(timeoutSeconds: 0.6) {
                    mihomoMode = .idle
                    return
                }
            }
            startMihomoLocked(mode: .idle, configPath: idleMihomoConfigPath)
        case .active:
            if mihomoProcess?.isRunning == true && mihomoMode == .active {
                return
            }
            startMihomoLocked(mode: .active, configPath: activeMihomoConfigPath)
        }
    }

    private func startMihomoLocked(mode: MihomoMode, configPath: String) {
        stopMihomoLocked()
        cleanupOrphanGuardianMihomoIfNeeded()

        guard FileManager.default.isExecutableFile(atPath: mihomoBinaryPath) else {
            lastError = GuardianDaemonError.mihomoBinaryMissing(mihomoBinaryPath).localizedDescription
            return
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: mihomoBinaryPath)
        process.arguments = ["-d", runtimeDirectory, "-f", configPath]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice

        expectingMihomoTermination = false
        process.terminationHandler = { [weak self] terminated in
            self?.handleMihomoTermination(pid: terminated.processIdentifier, status: terminated.terminationStatus)
        }

        do {
            try process.run()
            self.mihomoProcess = process
            self.mihomoMode = mode
        } catch {
            self.mihomoProcess = nil
            self.mihomoMode = .stopped
            self.lastError = "Failed to launch embedded mihomo: \(error.localizedDescription)"
        }
    }

    private func stopMihomoLocked() {
        guard let process = mihomoProcess else {
            mihomoMode = .stopped
            return
        }
        expectingMihomoTermination = true
        let pid = process.processIdentifier
        if process.isRunning {
            process.terminate()
            let deadline = Date().addingTimeInterval(1.5)
            while process.isRunning && Date() < deadline {
                usleep(25_000)
            }
            if process.isRunning && pid > 0 {
                Darwin.kill(pid, SIGKILL)
                process.waitUntilExit()
            }
        }
        mihomoProcess = nil
        mihomoMode = .stopped
        expectingMihomoTermination = false
    }

    private func handleMihomoTermination(pid: Int32, status: Int32) {
        engineQueue.async { [weak self] in
            guard let self else { return }
            guard self.mihomoProcess?.processIdentifier == pid else { return }
            let expected = self.expectingMihomoTermination || self.isShuttingDown
            self.mihomoProcess = nil
            self.mihomoMode = .stopped
            self.tunActive = false

            if !expected && (self.currentState == .blocking || self.routesInstalled) {
                // Fail-Safe：阻断态下 mihomo 意外崩溃，立即卸载所有覆盖路由并刷新 DNS
                self.suppressRouteEventsUntil = Date().addingTimeInterval(0.25)
                self.routeController.disengageAllRoutes()
                self.suppressRouteEventsUntil = Date().addingTimeInterval(0.15)
                self.routeController.flushSystemDNSCache()
                self.routesInstalled = false
                self.ipv6RoutesInstalled = false
                self.currentState = .paused
                self.lastError = "Embedded mihomo exited unexpectedly (status=\(status)); routes disengaged for fail-safe"
                self.updatedAt = Date()
            }
        }
    }

    /// 检测 127.0.0.1:19099 是否被残留孤儿 mihomo 占口（HTTP 401 或非当前子进程占口）并清理
    private func cleanupOrphanGuardianMihomoIfNeeded() {
        let statusCode = sendLoopbackHTTPRequest(
            method: "GET",
            path: "/version",
            secret: controllerSecret,
            body: nil
        )
        guard let code = statusCode else { return }
        // 若收到 401（密钥不匹配的孤儿）或未追踪进程响应 200，则定位并终止孤儿 guardian mihomo
        if code == 401 || mihomoProcess == nil {
            terminateOrphanGuardianMihomoProcesses()
            // 最多等待 1 秒让 19099 端口释放
            let deadline = Date().addingTimeInterval(1.0)
            while Date() < deadline {
                if sendLoopbackHTTPRequest(method: "GET", path: "/version", secret: controllerSecret, body: nil) == nil {
                    break
                }
                usleep(25_000)
            }
        }
    }

    private func terminateOrphanGuardianMihomoProcesses() {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/ps")
        process.arguments = ["-axo", "pid=,args="]
        process.standardInput = FileHandle.nullDevice
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            guard let output = String(data: data, encoding: .utf8) else { return }

            let selfPID = getpid()
            let trackedPID = mihomoProcess?.processIdentifier ?? -1
            var orphanPIDs: [pid_t] = []

            for rawLine in output.split(separator: "\n") {
                let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !line.isEmpty else { continue }
                let parts = line.split(maxSplits: 1, whereSeparator: { $0 == " " || $0 == "\t" })
                guard parts.count == 2, let pid = pid_t(parts[0]) else { continue }
                guard pid > 1, pid != selfPID, pid != trackedPID else { continue }

                let args = String(parts[1])
                let isGuardianMihomo = args.contains("mihomo")
                    && (args.contains(runtimeDirectory)
                        || args.contains("routeguard-guardian")
                        || args.contains("guard-mihomo-")
                        || args.contains(RouteGuardPaths.installedMihomoBinaryPath))
                if isGuardianMihomo {
                    orphanPIDs.append(pid)
                }
            }

            for pid in orphanPIDs {
                _ = Darwin.kill(pid, SIGTERM)
            }
            if !orphanPIDs.isEmpty {
                usleep(250_000)
                for pid in orphanPIDs where Darwin.kill(pid, 0) == 0 {
                    _ = Darwin.kill(pid, SIGKILL)
                }
            }
        } catch {
            // ignore ps failure
        }
    }

    private func waitForGuardianTUNLocked(timeoutSeconds: TimeInterval) -> String? {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if mihomoProcess?.isRunning != true {
                return nil
            }
            if let utun = routeController.findGuardianTUNInterface() {
                return utun
            }
            usleep(25_000)
        }
        guard mihomoProcess?.isRunning == true else { return nil }
        return routeController.findGuardianTUNInterface()
    }

    private func waitForGuardianTUNDisappearLocked(timeoutSeconds: TimeInterval) -> Bool {
        let deadline = Date().addingTimeInterval(timeoutSeconds)
        while Date() < deadline {
            if routeController.findGuardianTUNInterface() == nil {
                return true
            }
            usleep(25_000)
        }
        return routeController.findGuardianTUNInterface() == nil
    }

    private func refreshManagedAppsRuleProviderViaController() -> Bool {
        let status = sendLoopbackHTTPRequest(
            method: "PUT",
            path: "/providers/rules/managed-apps",
            secret: controllerSecret,
            body: nil
        )
        if status == 401 {
            cleanupOrphanGuardianMihomoIfNeeded()
            return false
        }
        guard let code = status else { return false }
        return (200...299).contains(code)
    }

    private func reloadMihomoConfigViaController(configPath: String) -> Bool {
        let payload = ["path": configPath]
        guard let body = try? JSONSerialization.data(withJSONObject: payload) else {
            return false
        }
        let status = sendLoopbackHTTPRequest(
            method: "PUT",
            path: "/configs?force=true",
            secret: controllerSecret,
            body: body
        )
        if status == 401 {
            cleanupOrphanGuardianMihomoIfNeeded()
            return false
        }
        guard let code = status else { return false }
        return (200...299).contains(code)
    }

    /// 极简同步回环 HTTP 客户端（仅连 127.0.0.1:19099，用于守护控制口探测与热刷新，带超时和 O_CLOEXEC）
    private func sendLoopbackHTTPRequest(
        method: String,
        path: String,
        secret: String,
        body: Data?
    ) -> Int? {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        let fdFlags = fcntl(fd, F_GETFD, 0)
        if fdFlags >= 0 {
            _ = fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }
        var one: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: 1, tv_usec: 500_000)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = UInt16(GuardianRouteTable.guardianControllerPort).bigEndian
        addr.sin_addr = in_addr(s_addr: inet_addr(GuardianRouteTable.guardianControllerHost))

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard connectRC == 0 else { return nil }

        let bodyData = body ?? Data()
        var requestText = "\(method) \(path) HTTP/1.1\r\n"
        requestText += "Host: \(GuardianRouteTable.guardianControllerHost):\(GuardianRouteTable.guardianControllerPort)\r\n"
        requestText += "Authorization: Bearer \(secret)\r\n"
        requestText += "Connection: close\r\n"
        if !bodyData.isEmpty {
            requestText += "Content-Type: application/json\r\n"
            requestText += "Content-Length: \(bodyData.count)\r\n"
        }
        requestText += "\r\n"

        var rawRequest = Data(requestText.utf8)
        rawRequest.append(bodyData)

        let writeOK = rawRequest.withUnsafeBytes { rawBuf -> Bool in
            guard let base = rawBuf.baseAddress else { return false }
            var written = 0
            while written < rawBuf.count {
                let n = Darwin.write(fd, base.advanced(by: written), rawBuf.count - written)
                if n <= 0 {
                    if n < 0 && errno == EINTR { continue }
                    return false
                }
                written += n
            }
            return true
        }
        guard writeOK else { return nil }

        var responseBuf = [UInt8](repeating: 0, count: 1024)
        let n = responseBuf.withUnsafeMutableBytes { buf -> ssize_t in
            guard let base = buf.baseAddress else { return -1 }
            return Darwin.read(fd, base, buf.count)
        }
        guard n > 0 else { return nil }

        let header = String(decoding: responseBuf[..<n], as: UTF8.self)
        guard let firstLine = header.split(separator: "\r\n", maxSplits: 1).first else { return nil }
        let tokens = firstLine.split(separator: " ")
        guard tokens.count >= 2, let statusCode = Int(tokens[1]) else { return nil }
        return statusCode
    }

    private func buildStatusLocked() -> GuardianStatus {
        let running = mihomoProcess?.isRunning == true
        let pid = running ? mihomoProcess?.processIdentifier : nil
        return GuardianStatus(
            state: currentState,
            daemonPID: getpid(),
            mihomoPID: pid,
            mihomoRunning: running,
            routesInstalled: routesInstalled,
            ipv6RoutesInstalled: ipv6RoutesInstalled,
            tunActive: tunActive,
            binaryVersion: RouteGuardPaths.daemonBinaryVersion,
            lastError: lastError,
            updatedAt: updatedAt
        )
    }
}
