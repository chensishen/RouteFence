import Foundation
import Darwin

/// 内核路由事件类型（来自 macOS PF_ROUTE socket）
enum KernelRouteEvent: String, Sendable {
    case routeAdded = "RTM_ADD"
    case routeDeleted = "RTM_DELETE"
    case routeChanged = "RTM_CHANGE"
    case interfaceInfo = "RTM_IFINFO"
    case addressAdded = "RTM_NEWADDR"
    case addressDeleted = "RTM_DELADDR"
}

/// 监听 macOS 内核 `PF_ROUTE` socket，在路由表或 `utun` 网卡变动时毫秒级触发 fast-path 对账回调
final class KernelRouteMonitor: @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.routeguard.daemon.pfroute", qos: .userInteractive)
    private let lock = NSLock()
    private var readSource: DispatchSourceRead?
    private var socketFD: Int32 = -1
    private var running = false
    private let onEvent: @Sendable (KernelRouteEvent) -> Void

    init(onEvent: @escaping @Sendable (KernelRouteEvent) -> Void) {
        self.onEvent = onEvent
    }

    deinit {
        stop()
    }

    func start() throws {
        lock.lock()
        defer { lock.unlock() }
        guard !running else { return }

        let fd = Darwin.socket(PF_ROUTE, SOCK_RAW, 0)
        guard fd >= 0 else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
        }

        // 设置 O_CLOEXEC 与非阻塞读取，防止描述符泄漏至子进程（mihomo 等）
        let currentFDFlags = fcntl(fd, F_GETFD, 0)
        if currentFDFlags >= 0 {
            _ = fcntl(fd, F_SETFD, currentFDFlags | FD_CLOEXEC)
        }
        let currentStatusFlags = fcntl(fd, F_GETFL, 0)
        if currentStatusFlags >= 0 {
            _ = fcntl(fd, F_SETFL, currentStatusFlags | O_NONBLOCK)
        }

        let source = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        let eventCallback = self.onEvent

        source.setEventHandler {
            Self.drainRouteMessages(fd: fd, onEvent: eventCallback)
        }
        source.setCancelHandler {
            Darwin.close(fd)
        }

        self.socketFD = fd
        self.readSource = source
        self.running = true
        source.resume()
    }

    func stop() {
        lock.lock()
        let source = readSource
        readSource = nil
        socketFD = -1
        running = false
        lock.unlock()

        source?.cancel()
    }

    private static func drainRouteMessages(
        fd: Int32,
        onEvent: @Sendable (KernelRouteEvent) -> Void
    ) {
        var buffer = [UInt8](repeating: 0, count: 4096)
        var latestEvent: KernelRouteEvent?

        while true {
            let bytesRead = buffer.withUnsafeMutableBytes { rawBuf -> ssize_t in
                guard let base = rawBuf.baseAddress else { return -1 }
                return Darwin.read(fd, base, rawBuf.count)
            }

            if bytesRead < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK {
                    break
                }
                if err == EINTR {
                    continue
                }
                break
            }

            if bytesRead == 0 {
                break
            }

            // rt_msghdr 前 4 字节为 (u_short rtm_msglen, u_char rtm_version, u_char rtm_type)
            // 所有 PF_ROUTE 消息（rt_msghdr / if_msghdr / ifa_msghdr）均共享此 4 字节头部布局
            if bytesRead >= 4 {
                let rtmType = Int32(buffer[3])
                if let event = mapRouteMessageType(rtmType) {
                    latestEvent = event
                }
            }
        }

        if let event = latestEvent {
            onEvent(event)
        }
    }

    private static func mapRouteMessageType(_ rtmType: Int32) -> KernelRouteEvent? {
        switch rtmType {
        case RTM_ADD:
            return .routeAdded
        case RTM_DELETE:
            return .routeDeleted
        case RTM_CHANGE:
            return .routeChanged
        case RTM_IFINFO:
            return .interfaceInfo
        case RTM_NEWADDR:
            return .addressAdded
        case RTM_DELADDR:
            return .addressDeleted
        default:
            return nil
        }
    }
}
