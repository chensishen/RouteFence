import Foundation
import Darwin

/// 正在运行进程的只读快照信息（用于界面展示与诊断）
public struct RunningProcessInfo: Equatable, Hashable, Sendable {
    public let pid: Int32
    public let executablePath: String
    public let processName: String

    public init(pid: Int32, executablePath: String, processName: String? = nil) {
        self.pid = pid
        let normalized = AppPathMatcher.normalizePath(executablePath)
        self.executablePath = normalized
        if let processName, !processName.isEmpty {
            self.processName = processName
        } else {
            self.processName = (normalized as NSString).lastPathComponent
        }
    }
}

/// 围栏内应用的只读进程检查与受保护路径校验器（严格遵循 R2 / K5：只读诊断，不中断或挂起任何应用进程）。
public enum ProcessController {
    /// 判断目标路径是否属于系统核心路径、Clash 客户端或 RouteGuard/RouteFence 自身（禁止加入围栏）
    public static func isProtectedSystemOrClashPath(_ path: String) -> Bool {
        AppPathMatcher.isProtectedSystemOrClashPath(path)
    }

    /// 枚举当前系统所有可读取可执行文件路径的活跃进程（纯值类型复制，内存安全）
    public static func runningProcesses() -> [RunningProcessInfo] {
        let estimatedCount = proc_listallpids(nil, 0)
        guard estimatedCount > 0 else { return [] }

        let capacity = Int(estimatedCount) + 64
        var pids = [pid_t](repeating: 0, count: capacity)
        let bytesWritten = proc_listallpids(&pids, Int32(capacity * MemoryLayout<pid_t>.stride))
        guard bytesWritten > 0 else { return [] }

        let count = Int(bytesWritten) / MemoryLayout<pid_t>.stride
        guard count > 0 else { return [] }

        let maxPathBufferSize = Int(MAXPATHLEN) * 4
        var pathBuffer = [CChar](repeating: 0, count: maxPathBufferSize)
        var results: [RunningProcessInfo] = []
        results.reserveCapacity(min(count, 256))

        for index in 0..<min(count, pids.count) {
            let pid = pids[index]
            guard pid > 0 else { continue }

            let length = proc_pidpath(pid, &pathBuffer, UInt32(maxPathBufferSize))
            guard length > 0 else { continue }

            let byteCount = min(Int(length), maxPathBufferSize - 1)
            let utf8Bytes = pathBuffer[0..<byteCount].map { UInt8(bitPattern: $0) }
            let path = String(decoding: utf8Bytes, as: UTF8.self)
            guard !path.isEmpty else { continue }

            results.append(RunningProcessInfo(pid: pid, executablePath: path))
        }

        return results.sorted { $0.pid < $1.pid }
    }

    /// 查找指定围栏内应用当前正在运行的全部进程快照（含 `.app` 包内 Helper 与 `extraPaths`）
    public static func runningProcesses(
        for app: ManagedApp,
        in snapshot: [RunningProcessInfo]? = nil
    ) -> [RunningProcessInfo] {
        let processes = snapshot ?? runningProcesses()
        return processes.filter { info in
            AppPathMatcher.matches(processPath: info.executablePath, app: app)
        }
    }

    /// 查找指定围栏内应用当前正在运行的全部 PID（只读，供 UI 展示与诊断使用）
    public static func runningPIDs(
        for app: ManagedApp,
        in snapshot: [RunningProcessInfo]? = nil
    ) -> [Int32] {
        runningProcesses(for: app, in: snapshot).map(\.pid)
    }

    /// 判断指定围栏内应用当前是否有任意活跃进程
    public static func isAppRunning(
        _ app: ManagedApp,
        in snapshot: [RunningProcessInfo]? = nil
    ) -> Bool {
        !runningPIDs(for: app, in: snapshot).isEmpty
    }
}
