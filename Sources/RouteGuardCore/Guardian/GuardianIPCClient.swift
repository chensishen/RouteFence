import Foundation
import Darwin

/// Guardian Unix Domain Socket IPC 通信协议（供 AppCoordinator 与测试注入）
public protocol GuardianIPCControlling: Sendable {
    func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus
    func fetchStatus() async throws -> GuardianStatus
    func flushDNS() async throws -> GuardianStatus?
    func shutdown() async throws
}

/// Guardian IPC 错误定义
public enum GuardianIPCError: Error, LocalizedError, Equatable, Sendable {
    case invalidSocketPath(String)
    case socketCreationFailed(Int32)
    case connectFailed(Int32, String)
    case sendFailed(Int32, String)
    case receiveFailed(Int32, String)
    case timeout
    case responseTooLarge
    case invalidResponse(String)
    case daemonError(String)

    public var errorDescription: String? {
        switch self {
        case .invalidSocketPath(let path):
            return "无效的守护进程 Socket 路径：\(path)"
        case .socketCreationFailed(let code):
            return "创建 Unix Socket 失败（errno=\(code)）"
        case .connectFailed(let code, let message):
            return "无法连接内置断网守护进程（errno=\(code)）：\(message)"
        case .sendFailed(let code, let message):
            return "向守护进程发送请求失败（errno=\(code)）：\(message)"
        case .receiveFailed(let code, let message):
            return "读取守护进程响应失败（errno=\(code)）：\(message)"
        case .timeout:
            return "守护进程 IPC 通信超时"
        case .responseTooLarge:
            return "守护进程响应超过大小上限"
        case .invalidResponse(let detail):
            return "守护进程返回无效 JSON 响应：\(detail)"
        case .daemonError(let detail):
            return "守护进程执行失败：\(detail)"
        }
    }
}

/// Unix Domain Socket (`AF_UNIX`, `SOCK_STREAM`) 守护进程 IPC 客户端
/// - 设置 `O_CLOEXEC` 与 `SO_NOSIGPIPE`
/// - 设置 10 秒读写超时（`SO_RCVTIMEO` / `SO_SNDTIMEO`，遵循第 6.5 节抗重启与防误重载）
/// - 采用换行分隔的 JSON（NDJSON）帧协议传输 `GuardianIPCRequest` / `GuardianIPCResponse`
public struct GuardianIPCClient: GuardianIPCControlling, Sendable {
    public static let defaultIOTimeoutSeconds: TimeInterval = 10.0
    public static let maxResponseBytes: Int = 1024 * 1024 // 1 MiB

    public let socketPath: String
    public let ioTimeoutSeconds: TimeInterval

    public init(
        socketPath: String = RouteGuardPaths.daemonSocketPath,
        ioTimeoutSeconds: TimeInterval = GuardianIPCClient.defaultIOTimeoutSeconds
    ) {
        self.socketPath = socketPath
        self.ioTimeoutSeconds = max(0.1, ioTimeoutSeconds)
    }

    public func syncConfig(_ config: GuardianConfig) async throws -> GuardianStatus {
        let response = try await send(command: .syncConfig(config.sanitized()))
        guard let status = response.status else {
            throw GuardianIPCError.invalidResponse("syncConfig 响应缺少 status 字段")
        }
        return status
    }

    public func fetchStatus() async throws -> GuardianStatus {
        let response = try await send(command: .status)
        guard let status = response.status else {
            throw GuardianIPCError.invalidResponse("status 响应缺少 status 字段")
        }
        return status
    }

    public func flushDNS() async throws -> GuardianStatus? {
        let response = try await send(command: .flushDNS)
        return response.status
    }

    public func shutdown() async throws {
        _ = try await send(command: .shutdown)
    }

    /// 发送单条 IPC 请求并等待换行分隔的 JSON 响应
    public func send(command: GuardianIPCCommand) async throws -> GuardianIPCResponse {
        let request = GuardianIPCRequest(command: command)
        let path = self.socketPath
        let timeout = self.ioTimeoutSeconds

        return try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let response = try Self.performSyncExchange(
                        request: request,
                        socketPath: path,
                        timeoutSeconds: timeout
                    )
                    continuation.resume(returning: response)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: - POSIX Unix Socket Transport

    private static func performSyncExchange(
        request: GuardianIPCRequest,
        socketPath: String,
        timeoutSeconds: TimeInterval
    ) throws -> GuardianIPCResponse {
        guard !socketPath.isEmpty,
              socketPath.hasPrefix("/"),
              !socketPath.contains("\0"),
              !socketPath.contains("\n"),
              !socketPath.contains("\r") else {
            throw GuardianIPCError.invalidSocketPath(socketPath)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw GuardianIPCError.socketCreationFailed(errno)
        }
        defer { _ = Darwin.close(fd) }

        // 防止子进程继承文件描述符，并防止对端关闭引发 SIGPIPE 导致主进程异常退出
        _ = Darwin.fcntl(fd, F_SETFD, FD_CLOEXEC)
        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_NOSIGPIPE,
            &noSigPipe,
            socklen_t(MemoryLayout<Int32>.size)
        )

        // 设置读写超时（默认 10 秒）
        let wholeSeconds = Int(timeoutSeconds)
        let micros = Int32((timeoutSeconds - Double(wholeSeconds)) * 1_000_000)
        var tv = timeval(tv_sec: wholeSeconds, tv_usec: max(0, micros))
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv,
            socklen_t(MemoryLayout<timeval>.size)
        )
        _ = Darwin.setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv,
            socklen_t(MemoryLayout<timeval>.size)
        )

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathUTF8 = Array(socketPath.utf8)
        let maxSunPathSize = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathUTF8.count < maxSunPathSize else {
            throw GuardianIPCError.invalidSocketPath("Socket 路径超过 Unix Domain Socket 长度上限：\(socketPath)")
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { rawBuffer in
            rawBuffer.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in pathUTF8.enumerated() {
                rawBuffer[idx] = byte
            }
        }
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let connectResult: Int32 = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockAddrPtr in
                Darwin.connect(fd, sockAddrPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectResult == 0 else {
            let err = errno
            if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                throw GuardianIPCError.timeout
            }
            throw GuardianIPCError.connectFailed(err, String(cString: strerror(err)))
        }

        // 编码并发送 NDJSON 请求
        let encoder = JSONEncoder()
        var payload = try encoder.encode(request)
        payload.append(0x0A) // '\n'

        try writeAll(fd: fd, data: payload)

        // 读取单行 NDJSON 响应
        let responseData = try readLine(fd: fd, maxBytes: maxResponseBytes)
        guard !responseData.isEmpty else {
            throw GuardianIPCError.invalidResponse("守护进程关闭连接且未返回数据")
        }

        let decoder = makeFlexibleJSONDecoder()
        let response: GuardianIPCResponse
        do {
            response = try decoder.decode(GuardianIPCResponse.self, from: responseData)
        } catch {
            throw GuardianIPCError.invalidResponse(error.localizedDescription)
        }

        guard response.ok else {
            throw GuardianIPCError.daemonError(response.error ?? "守护进程拒绝该请求")
        }

        return response
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            var totalWritten = 0
            let count = rawBuffer.count
            while totalWritten < count {
                let written = Darwin.send(fd, baseAddress.advanced(by: totalWritten), count - totalWritten, 0)
                if written < 0 {
                    let err = errno
                    if err == EINTR { continue }
                    if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                        throw GuardianIPCError.timeout
                    }
                    throw GuardianIPCError.sendFailed(err, String(cString: strerror(err)))
                }
                if written == 0 {
                    throw GuardianIPCError.sendFailed(EPIPE, "对端提前关闭连接")
                }
                totalWritten += written
            }
        }
    }

    private static func readLine(fd: Int32, maxBytes: Int) throws -> Data {
        var accumulated = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while true {
            let bytesRead = Darwin.recv(fd, &chunk, chunk.count, 0)
            if bytesRead < 0 {
                let err = errno
                if err == EINTR { continue }
                if err == EAGAIN || err == EWOULDBLOCK || err == ETIMEDOUT {
                    throw GuardianIPCError.timeout
                }
                throw GuardianIPCError.receiveFailed(err, String(cString: strerror(err)))
            }
            if bytesRead == 0 {
                break
            }

            if let newlineIdx = chunk[0..<bytesRead].firstIndex(of: 0x0A) {
                accumulated.append(contentsOf: chunk[0..<newlineIdx])
                break
            } else {
                accumulated.append(contentsOf: chunk[0..<bytesRead])
                if accumulated.count > maxBytes {
                    throw GuardianIPCError.responseTooLarge
                }
            }
        }

        return accumulated
    }

    /// 兼容默认 Double 时间戳与 ISO-8601 字符串时间戳，确保与守护进程不同编码配置无歧义互通
    private static func makeFlexibleJSONDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            if let seconds = try? container.decode(Double.self) {
                return Date(timeIntervalSinceReferenceDate: seconds)
            }
            if let isoString = try? container.decode(String.self) {
                let formatterWithFractional = ISO8601DateFormatter()
                formatterWithFractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
                if let date = formatterWithFractional.date(from: isoString) {
                    return date
                }
                let standardFormatter = ISO8601DateFormatter()
                standardFormatter.formatOptions = [.withInternetDateTime]
                if let date = standardFormatter.date(from: isoString) {
                    return date
                }
            }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "无法解析 Date 字段")
        }
        return decoder
    }
}
