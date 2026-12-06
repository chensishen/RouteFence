import Foundation
import Darwin

/// 内存安全、Swift 6 并发安全的系统活跃 `utun` 网卡探测器（供 BypassInspector 与 WatchdogService 共享）
/// 严格复制 C 缓冲区为值类型 `String`，绝不在 `freeifaddrs` 后引用任何原始指针（K2 防护）。
public enum TUNInterfaceInspector {
    public struct TUNInterfaceInfo: Equatable, Sendable {
        public let name: String
        public let addresses: [String]

        public init(name: String, addresses: [String]) {
            self.name = name
            self.addresses = addresses
        }
    }

    /// 扫描当前系统所有 UP & RUNNING 的 `utun*` 接口及分配地址（排除守护自用 TUN 地址）
    public static func activeClashTUNInterfaces(
        excludingAddresses: Set<String> = GuardianRouteTable.guardianSelfTUNIPs
    ) -> [TUNInterfaceInfo] {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return []
        }
        defer { freeifaddrs(ifaddrPtr) }

        var byInterface: [String: [String]] = [:]
        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr

        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }

            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isRunning = (flags & IFF_RUNNING) != 0
            guard isUp && isRunning else { continue }

            guard let cName = current.pointee.ifa_name else { continue }
            let name = String(cString: cName)
            guard name.hasPrefix("utun") else { continue }

            guard let addrPtr = current.pointee.ifa_addr else { continue }
            let family = Int32(addrPtr.pointee.sa_family)
            guard family == AF_INET || family == AF_INET6 else { continue }

            var hostBuffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let addrLen: socklen_t = (family == AF_INET)
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)

            let rc = getnameinfo(
                addrPtr,
                addrLen,
                &hostBuffer,
                socklen_t(hostBuffer.count),
                nil,
                0,
                NI_NUMERICHOST
            )
            guard rc == 0 else { continue }

            // 显式以 NUL 截断构造全新 Swift String 值（避免非终止缓冲或悬垂指针）
            hostBuffer[hostBuffer.count - 1] = 0
            let nulIndex = hostBuffer.firstIndex(of: 0) ?? hostBuffer.count
            let utf8Bytes = hostBuffer[..<nulIndex].map { UInt8(bitPattern: $0) }
            var ip = String(decoding: utf8Bytes, as: UTF8.self)
            if let zoneIndex = ip.firstIndex(of: "%") {
                ip = String(ip[..<zoneIndex])
            }
            guard !ip.isEmpty else { continue }
            // 忽略 link-local fe80:: 地址作为 VPN TUN 判定依据，仅保留常规地址
            if ip.lowercased().hasPrefix("fe80:") {
                continue
            }

            byInterface[name, default: []].append(ip)
        }

        var result: [TUNInterfaceInfo] = []
        for name in byInterface.keys.sorted() {
            let addrs = Array(Set(byInterface[name] ?? [])).sorted()
            // 若该 utun 绑定了守护自用 TUN IP（198.20.0.1 / fdfe:dcba:9877::1），则整张接口排除
            let isGuardianSelf = addrs.contains { excludingAddresses.contains($0) }
            guard !isGuardianSelf, !addrs.isEmpty else { continue }
            result.append(TUNInterfaceInfo(name: name, addresses: addrs))
        }
        return result
    }

    public static func isTUNInterfaceActive(
        excludingAddresses: Set<String> = GuardianRouteTable.guardianSelfTUNIPs
    ) -> Bool {
        !activeClashTUNInterfaces(excludingAddresses: excludingAddresses).isEmpty
    }

    /// 返回不可变值类型快照数组，避免共享集合并发读崩溃（K2）
    public static func activeTUNLocalIPs(
        configuredAddresses: [String] = [],
        excludingAddresses: Set<String> = GuardianRouteTable.guardianSelfTUNIPs
    ) -> Set<String> {
        let configuredSnapshot = Array(configuredAddresses)
        var ips = Set<String>()
        for iface in activeClashTUNInterfaces(excludingAddresses: excludingAddresses) {
            for ip in iface.addresses {
                ips.insert(ip)
            }
        }
        for raw in configuredSnapshot {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { continue }
            let ipOnly = trimmed.split(separator: "/").first.map(String.init) ?? trimmed
            if !excludingAddresses.contains(ipOnly) {
                ips.insert(ipOnly)
            }
        }
        return ips
    }
}
