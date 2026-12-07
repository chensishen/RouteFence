import Foundation
import Darwin
import OSLog
import RouteGuardCore

private struct DaemonCLIOptions {
    var embedded = false
    var parentPID: pid_t?
    var socketPath = RouteGuardPaths.daemonSocketPath
    var runtimeDirectory = RouteGuardPaths.guardianRuntimeDirectory
    var mihomoPath: String?
    var printVersion = false

    static func parse(_ arguments: [String]) -> DaemonCLIOptions {
        var opts = DaemonCLIOptions()
        var idx = 1
        while idx < arguments.count {
            let arg = arguments[idx]
            switch arg {
            case "--embedded":
                opts.embedded = true
            case "--parent-pid":
                if idx + 1 < arguments.count, let parsed = pid_t(arguments[idx + 1]), parsed > 0 {
                    opts.parentPID = parsed
                    idx += 1
                }
            case "--socket-path":
                if idx + 1 < arguments.count {
                    opts.socketPath = arguments[idx + 1]
                    idx += 1
                }
            case "--runtime-dir":
                if idx + 1 < arguments.count {
                    opts.runtimeDirectory = arguments[idx + 1]
                    idx += 1
                }
            case "--mihomo-path":
                if idx + 1 < arguments.count {
                    opts.mihomoPath = arguments[idx + 1]
                    idx += 1
                }
            case "--version", "-v":
                opts.printVersion = true
            default:
                break
            }
            idx += 1
        }
        return opts
    }
}

/// 调用 BSD `flock(2)`（避免与 Darwin `struct flock` 名称冲突）
@_silgen_name("flock")
private func bsdFlock(_ fd: Int32, _ operation: Int32) -> Int32

/// 进程级单实例锁（`daemon.lock` + `O_CLOEXEC` + `flock`）
private final class DaemonInstanceLock {
    private var fd: Int32 = -1

    func acquire(at path: String) throws {
        var st = stat()
        if Darwin.lstat(path, &st) == 0 {
            guard (st.st_mode & S_IFMT) == S_IFREG else {
                throw GuardianDaemonError.unsafeFilePath(path)
            }
        }

        let opened = Darwin.open(path, O_CREAT | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0o600)
        guard opened >= 0 else {
            throw GuardianDaemonError.fileWriteFailed(path, errno)
        }

        if bsdFlock(opened, LOCK_EX | LOCK_NB) != 0 {
            let err = errno
            Darwin.close(opened)
            throw POSIXError(POSIXErrorCode(rawValue: err) ?? .EWOULDBLOCK)
        }

        _ = Darwin.ftruncate(opened, 0)
        let pidString = "\(getpid())\n"
        _ = pidString.withCString { cStr in
            Darwin.write(opened, cStr, strlen(cStr))
        }
        self.fd = opened
    }

    func release() {
        if fd >= 0 {
            _ = bsdFlock(fd, LOCK_UN)
            Darwin.close(fd)
            fd = -1
        }
    }

    deinit {
        release()
    }
}

/// 统一管理守护生命周期、SIGTERM/SIGINT 信号和父进程退出监测，确保零孤儿、零残留路由
private final class DaemonLifecycleCoordinator: @unchecked Sendable {
    private let daemon: GuardianDaemon
    private let ipcServer: UnixIPCServer
    private let instanceLock: DaemonInstanceLock
    private let logger: Logger
    private let controlQueue = DispatchQueue(label: "com.routeguard.daemon.lifecycle", qos: .userInitiated)

    private var sigTermSource: DispatchSourceSignal?
    private var sigIntSource: DispatchSourceSignal?
    private var parentExitSource: DispatchSourceProcess?
    private var parentPollTimer: DispatchSourceTimer?
    private var terminated = false

    init(
        daemon: GuardianDaemon,
        ipcServer: UnixIPCServer,
        instanceLock: DaemonInstanceLock,
        logger: Logger
    ) {
        self.daemon = daemon
        self.ipcServer = ipcServer
        self.instanceLock = instanceLock
        self.logger = logger
    }

    func installSignalHandlers() {
        signal(SIGPIPE, SIG_IGN)
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT, SIG_IGN)

        let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: controlQueue)
        termSource.setEventHandler { [weak self] in
            self?.shutdownAndExit(code: 0, reason: "SIGTERM")
        }
        termSource.resume()
        self.sigTermSource = termSource

        let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: controlQueue)
        intSource.setEventHandler { [weak self] in
            self?.shutdownAndExit(code: 0, reason: "SIGINT")
        }
        intSource.resume()
        self.sigIntSource = intSource
    }

    func watchParentProcess(pid parentPID: pid_t) {
        guard parentPID > 1 else { return }

        // 立即探测父进程是否已退出
        if !isProcessAlive(pid: parentPID) {
            shutdownAndExit(code: 0, reason: "parent-already-exited(\(parentPID))")
            return
        }

        // 1. kqueue EVFILT_PROC NOTE_EXIT 毫秒级感知父进程退出或崩溃
        let procSource = DispatchSource.makeProcessSource(
            identifier: parentPID,
            eventMask: .exit,
            queue: controlQueue
        )
        procSource.setEventHandler { [weak self] in
            self?.shutdownAndExit(code: 0, reason: "parent-kqueue-exit(\(parentPID))")
        }
        procSource.resume()
        self.parentExitSource = procSource

        // 2. 1s 周期 `kill(parentPID, 0)` + `getppid()` 兜底监测
        let timer = DispatchSource.makeTimerSource(queue: controlQueue)
        timer.schedule(deadline: .now() + .seconds(1), repeating: .seconds(1), leeway: .milliseconds(100))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            if !self.isProcessAlive(pid: parentPID) || (getppid() == 1 && parentPID != 1) {
                self.shutdownAndExit(code: 0, reason: "parent-poll-exit(\(parentPID))")
            }
        }
        timer.resume()
        self.parentPollTimer = timer
    }

    func shutdownAndExit(code: Int32, reason: String = "requested") {
        controlQueue.async { [weak self] in
            guard let self else { return }
            guard !self.terminated else { return }
            self.terminated = true

            self.logger.notice("RouteGuardDaemon shutting down: reason=\(reason, privacy: .public) exitCode=\(code)")

            self.parentPollTimer?.cancel()
            self.parentPollTimer = nil
            self.parentExitSource?.cancel()
            self.parentExitSource = nil
            self.sigTermSource?.cancel()
            self.sigTermSource = nil
            self.sigIntSource?.cancel()
            self.sigIntSource = nil

            self.ipcServer.stop()
            self.daemon.shutdownAndCleanUp()
            self.instanceLock.release()
            self.logger.notice("RouteGuardDaemon shutdown complete: exitCode=\(code)")
            Darwin.exit(code)
        }
    }

    private func isProcessAlive(pid: pid_t) -> Bool {
        if Darwin.kill(pid, 0) == 0 {
            return true
        }
        return errno == EPERM
    }
}

private func runRouteGuardDaemon() {
    let options = DaemonCLIOptions.parse(CommandLine.arguments)
    if options.printVersion {
        print(RouteGuardPaths.daemonBinaryVersion)
        Darwin.exit(0)
    }

    let logger = Logger(subsystem: "com.routeguard.daemon", category: "lifecycle")

    // 先捕获原始真实 UID/GID，用于 UnixIPCServer socket 属主与对端凭据白名单
    let realUID = getuid()
    let realGID = getgid()
    let initialEUID = geteuid()

    // setuid root 模式下，将 real UID/GID 一并提升为 0，确保子进程（mihomo / /sbin/route / killall）不因 uid!=0 触发 EPERM
    var setgidError: Int32 = 0
    var setuidError: Int32 = 0
    if initialEUID == 0 && (realUID != 0 || realGID != 0) {
        if Darwin.setgid(0) != 0 {
            setgidError = errno
        }
        if Darwin.setuid(0) != 0 {
            setuidError = errno
        }
    }

    let watchedParentPID: pid_t = options.parentPID ?? (options.embedded ? getppid() : 0)
    logger.notice(
        "RouteGuardDaemon starting: pid=\(getpid()) realUID=\(realUID) realGID=\(realGID) initialEUID=\(initialEUID) uid=\(getuid()) euid=\(geteuid()) gid=\(getgid()) egid=\(getegid()) embedded=\(options.embedded) parentPID=\(watchedParentPID) socketPath=\(options.socketPath, privacy: .public)"
    )
    if setgidError != 0 || setuidError != 0 {
        logger.error("RouteGuardDaemon privilege elevation incomplete: setgidErrno=\(setgidError) setuidErrno=\(setuidError)")
    }

    let mihomoPath = options.mihomoPath ?? GuardianDaemon.resolveDefaultMihomoPath()
    let instanceLock = DaemonInstanceLock()

    // 提前构造占位回调，待 lifecycle 就绪后绑定
    final class ShutdownBox: @unchecked Sendable {
        var handler: (@Sendable () -> Void)?
    }
    let shutdownBox = ShutdownBox()

    let daemon = GuardianDaemon(
        runtimeDirectory: options.runtimeDirectory,
        mihomoBinaryPath: mihomoPath,
        onShutdownComplete: {
            shutdownBox.handler?()
        }
    )

    do {
        try daemon.prepareRuntimeDirectory()
        let lockPath = "\(options.runtimeDirectory)/daemon.lock"
        try instanceLock.acquire(at: lockPath)
        try daemon.start()
    } catch {
        logger.error("RouteGuardDaemon startup failed: \(error.localizedDescription, privacy: .public)")
        fputs("RouteGuardDaemon startup failed: \(error.localizedDescription)\n", stderr)
        instanceLock.release()
        Darwin.exit(1)
    }

    // 确定授权连接的对端 UID / GID：
    // setuid root 模式下，realUID/realGID 为启动守护的本机用户（RouteGuard.app）；始终允许 root (0)
    let allowedUIDs: Set<uid_t> = [0, realUID, geteuid()]
    var allowedGIDs: Set<gid_t> = [0, realGID, getegid()]
    if let adminGroup = getgrnam("admin") {
        allowedGIDs.insert(adminGroup.pointee.gr_gid)
    }
    if let staffGroup = getgrnam("staff") {
        allowedGIDs.insert(staffGroup.pointee.gr_gid)
    }

    let ipcServer = UnixIPCServer(
        socketPath: options.socketPath,
        allowedUIDs: allowedUIDs,
        allowedGIDs: allowedGIDs,
        socketOwnerUID: realUID,
        socketOwnerGID: realGID,
        handler: { request in
            daemon.handleIPCRequest(request)
        }
    )

    let lifecycle = DaemonLifecycleCoordinator(
        daemon: daemon,
        ipcServer: ipcServer,
        instanceLock: instanceLock,
        logger: logger
    )
    shutdownBox.handler = {
        lifecycle.shutdownAndExit(code: 0, reason: "ipc-shutdown")
    }

    lifecycle.installSignalHandlers()

    do {
        try ipcServer.start()
        logger.notice("RouteGuardDaemon IPC ready: socketPath=\(options.socketPath, privacy: .public) ownerUID=\(realUID) ownerGID=\(realGID)")
    } catch {
        logger.error("RouteGuardDaemon IPC server start failed: \(error.localizedDescription, privacy: .public)")
        fputs("RouteGuardDaemon IPC server start failed: \(error.localizedDescription)\n", stderr)
        daemon.shutdownAndCleanUp()
        instanceLock.release()
        Darwin.exit(1)
    }

    if let parentPID = options.parentPID {
        lifecycle.watchParentProcess(pid: parentPID)
    } else if options.embedded {
        let ppid = getppid()
        if ppid > 1 {
            lifecycle.watchParentProcess(pid: ppid)
        }
    }

    dispatchMain()
}

runRouteGuardDaemon()
