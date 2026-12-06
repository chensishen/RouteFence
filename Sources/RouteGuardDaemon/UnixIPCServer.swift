import Foundation
import Darwin
import RouteGuardCore

enum UnixIPCServerError: Error, LocalizedError {
    case socketPathTooLong(String)
    case unsafeExistingPath(String)
    case socketCreateFailed(Int32)
    case bindFailed(Int32)
    case listenFailed(Int32)

    var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let path):
            return "Unix socket path exceeds sun_path limit: \(path)"
        case .unsafeExistingPath(let path):
            return "Refusing to replace non-socket path (possible symlink hijack): \(path)"
        case .socketCreateFailed(let code):
            return "Failed to create AF_UNIX socket: errno \(code)"
        case .bindFailed(let code):
            return "Failed to bind AF_UNIX socket: errno \(code)"
        case .listenFailed(let code):
            return "Failed to listen on AF_UNIX socket: errno \(code)"
        }
    }
}

/// 受 UID/GID 鉴权保护的 Unix Domain Socket IPC 服务端（newline-delimited JSON）
final class UnixIPCServer: @unchecked Sendable {
    typealias RequestHandler = @Sendable (GuardianIPCRequest) -> GuardianIPCResponse

    private static let maxRequestBytes = 1024 * 1024 // 1 MiB safety cap
    private static let ioTimeoutSeconds = 10

    let socketPath: String
    private let allowedUIDs: Set<uid_t>
    private let allowedGIDs: Set<gid_t>
    private let socketOwnerUID: uid_t
    private let socketOwnerGID: gid_t
    private let handler: RequestHandler

    private let acceptQueue = DispatchQueue(label: "com.routeguard.daemon.ipc.accept", qos: .userInitiated)
    private let clientQueue = DispatchQueue(label: "com.routeguard.daemon.ipc.client", qos: .userInitiated, attributes: .concurrent)
    private let lock = NSLock()
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?
    private var running = false

    init(
        socketPath: String = RouteGuardPaths.daemonSocketPath,
        allowedUIDs: Set<uid_t>,
        allowedGIDs: Set<gid_t>,
        socketOwnerUID: uid_t,
        socketOwnerGID: gid_t,
        handler: @escaping RequestHandler
    ) {
        self.socketPath = socketPath
        self.allowedUIDs = allowedUIDs
        self.allowedGIDs = allowedGIDs
        self.socketOwnerUID = socketOwnerUID
        self.socketOwnerGID = socketOwnerGID
        self.handler = handler
    }

    deinit {
        stop()
    }

    func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }

        try removeStaleSocketSafely(at: socketPath)

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixIPCServerError.socketCreateFailed(errno)
        }

        // 设置 O_CLOEXEC 与非阻塞 accept
        let fdFlags = fcntl(fd, F_GETFD, 0)
        if fdFlags >= 0 {
            _ = fcntl(fd, F_SETFD, fdFlags | FD_CLOEXEC)
        }
        let statusFlags = fcntl(fd, F_GETFL, 0)
        if statusFlags >= 0 {
            _ = fcntl(fd, F_SETFL, statusFlags | O_NONBLOCK)
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathUTF8 = Array(socketPath.utf8)
        let maxPathLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathUTF8.count < maxPathLen else {
            Darwin.close(fd)
            throw UnixIPCServerError.socketPathTooLong(socketPath)
        }

        withUnsafeMutableBytes(of: &addr.sun_path) { buf in
            buf.initializeMemory(as: UInt8.self, repeating: 0)
            for (idx, byte) in pathUTF8.enumerated() {
                buf[idx] = byte
            }
        }

        let bindResult = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(fd, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard bindResult == 0 else {
            let err = errno
            Darwin.close(fd)
            throw UnixIPCServerError.bindFailed(err)
        }

        // 设定 socket 属主与 0660 权限，确保启动守护的本机用户（RouteGuard.app）可连接且其他本地用户被隔离
        if geteuid() == 0 {
            _ = Darwin.chown(socketPath, socketOwnerUID, socketOwnerGID)
        }
        _ = Darwin.chmod(socketPath, 0o660)

        guard Darwin.listen(fd, 16) == 0 else {
            let err = errno
            Darwin.close(fd)
            try? removeStaleSocketSafely(at: socketPath)
            throw UnixIPCServerError.listenFailed(err)
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        source.setEventHandler { [weak self] in
            self?.acceptPendingClients(listenFD: fd)
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }

        self.listenFD = fd
        self.acceptSource = source
        self.running = true
        source.resume()
    }

    func stop() {
        lock.lock()
        let source = acceptSource
        acceptSource = nil
        listenFD = -1
        running = false
        lock.unlock()

        source?.cancel()
        try? removeStaleSocketSafely(at: socketPath)
    }

    // MARK: - Private

    private func removeStaleSocketSafely(at path: String) throws {
        var st = stat()
        if Darwin.lstat(path, &st) == 0 {
            let fileType = st.st_mode & S_IFMT
            guard fileType == S_IFSOCK else {
                throw UnixIPCServerError.unsafeExistingPath(path)
            }
            _ = Darwin.unlink(path)
        }
    }

    private func acceptPendingClients(listenFD: Int32) {
        while true {
            var clientAddr = sockaddr_un()
            var clientLen = socklen_t(MemoryLayout<sockaddr_un>.size)
            let clientFD = withUnsafeMutablePointer(to: &clientAddr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                    Darwin.accept(listenFD, sockPtr, &clientLen)
                }
            }

            if clientFD < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK {
                    break
                }
                if err == EINTR {
                    continue
                }
                break
            }

            // 为已接受连接设置 O_CLOEXEC 与 SO_NOSIGPIPE
            let fdFlags = fcntl(clientFD, F_GETFD, 0)
            if fdFlags >= 0 {
                _ = fcntl(clientFD, F_SETFD, fdFlags | FD_CLOEXEC)
            }
            var one: Int32 = 1
            _ = setsockopt(clientFD, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

            var timeout = timeval(tv_sec: Self.ioTimeoutSeconds, tv_usec: 0)
            _ = setsockopt(clientFD, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(clientFD, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

            clientQueue.async { [weak self] in
                self?.handleClient(fd: clientFD)
            }
        }
    }

    private func handleClient(fd: Int32) {
        defer { Darwin.close(fd) }

        // 1. 通过 getpeereid 校验对端 UID / GID
        var peerUID: uid_t = 0
        var peerGID: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUID, &peerGID) == 0 else {
            let resp = GuardianIPCResponse(requestID: "", ok: false, error: "Peer credential check failed")
            writeResponse(resp, to: fd)
            return
        }

        let isUIDAuthorized = allowedUIDs.contains(peerUID)
        let isGIDAuthorized = allowedGIDs.isEmpty || allowedGIDs.contains(peerGID) || peerUID == 0
        guard isUIDAuthorized && isGIDAuthorized else {
            let resp = GuardianIPCResponse(
                requestID: "",
                ok: false,
                error: "Unauthorized IPC peer (uid=\(peerUID), gid=\(peerGID))"
            )
            writeResponse(resp, to: fd)
            return
        }

        // 2. 读取单行 JSON 请求（以 '\n' 结尾或 EOF）
        guard let requestData = readLineData(from: fd) else {
            return
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let decodedRequest: GuardianIPCRequest
        do {
            decodedRequest = try decoder.decode(GuardianIPCRequest.self, from: requestData)
        } catch {
            // 回退默认日期策略以兼容客户端不同编码设置
            do {
                decodedRequest = try JSONDecoder().decode(GuardianIPCRequest.self, from: requestData)
            } catch {
                let resp = GuardianIPCResponse(
                    requestID: "",
                    ok: false,
                    error: "Invalid IPC request JSON: \(error.localizedDescription)"
                )
                writeResponse(resp, to: fd)
                return
            }
        }

        // 3. 在 IPC 边界强制消毒传入的 GuardianConfig
        let sanitizedRequest: GuardianIPCRequest
        switch decodedRequest.command {
        case .syncConfig(let rawConfig):
            sanitizedRequest = GuardianIPCRequest(
                requestID: decodedRequest.requestID,
                command: .syncConfig(rawConfig.sanitized())
            )
        case .status, .flushDNS, .shutdown:
            sanitizedRequest = decodedRequest
        }

        // 4. 分发处理并写回 newline-delimited JSON 响应
        let response = handler(sanitizedRequest)
        writeResponse(response, to: fd)
    }

    private func readLineData(from fd: Int32) -> Data? {
        var accumulated = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)

        while accumulated.count < Self.maxRequestBytes {
            let n = chunk.withUnsafeMutableBytes { buf -> ssize_t in
                guard let base = buf.baseAddress else { return -1 }
                return Darwin.read(fd, base, buf.count)
            }
            if n < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if n == 0 {
                break
            }
            if let newlineIdx = chunk[..<n].firstIndex(of: 0x0A) {
                accumulated.append(contentsOf: chunk[..<newlineIdx])
                break
            }
            accumulated.append(contentsOf: chunk[..<n])
        }

        guard !accumulated.isEmpty else { return nil }
        return accumulated
    }

    private func writeResponse(_ response: GuardianIPCResponse, to fd: Int32) {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard var data = try? encoder.encode(response) else { return }
        data.append(0x0A) // newline delimiter

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var totalWritten = 0
            while totalWritten < rawBuf.count {
                let written = Darwin.write(fd, base.advanced(by: totalWritten), rawBuf.count - totalWritten)
                if written < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if written == 0 { break }
                totalWritten += written
            }
        }
    }
}
