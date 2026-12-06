import Foundation
import Darwin
import RouteGuardCore

struct RouteInstallOutcome: Equatable, Sendable {
    let ipv4Installed: Bool
    let ipv6Installed: Bool
    let interfaceName: String
    let failedCIDRs: [String]
}

/// 严格管理守护 +1 bit 非冲突拆分覆盖路由与系统 DNS 缓存刷新
final class RouteController: @unchecked Sendable {
    private let lock = NSLock()
    private var installedIPv4CIDRs: Set<String> = []
    private var installedIPv6CIDRs: Set<String> = []
    private var currentInterfaceName: String?

    var hasInstalledIPv4Routes: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !installedIPv4CIDRs.isEmpty
    }

    var hasInstalledIPv6Routes: Bool {
        lock.lock()
        defer { lock.unlock() }
        return !installedIPv6CIDRs.isEmpty
    }

    /// 查找守护自用 `utun` 网卡（绑定 `198.20.0.1` 或 `fdfe:dcba:9877::1`）
    func findGuardianTUNInterface() -> String? {
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return nil
        }
        defer { freeifaddrs(ifaddrPtr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }

            let flags = Int32(current.pointee.ifa_flags)
            guard (flags & IFF_UP) != 0, (flags & IFF_RUNNING) != 0 else { continue }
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

            hostBuffer[hostBuffer.count - 1] = 0
            let nulIndex = hostBuffer.firstIndex(of: 0) ?? hostBuffer.count
            let utf8Bytes = hostBuffer[..<nulIndex].map { UInt8(bitPattern: $0) }
            var ip = String(decoding: utf8Bytes, as: UTF8.self)
            if let zoneIndex = ip.firstIndex(of: "%") {
                ip = String(ip[..<zoneIndex])
            }

            if GuardianRouteTable.guardianSelfTUNIPs.contains(ip) {
                return name
            }
        }
        return nil
    }

    /// 检查宿主机是否存在非 TUN 的 IPv6 默认路由（仅存在时才安装 IPv6 拆分覆盖路由）
    func hasNonTUNIPv6DefaultRoute() -> Bool {
        let output = runCommandCapture(executable: "/usr/sbin/netstat", arguments: ["-rn", "-f", "inet6"])
        guard output.exitCode == 0 else { return false }
        return Self.parseHasNonTUNIPv6DefaultRoute(netstatOutput: output.stdout)
    }

    static func parseHasNonTUNIPv6DefaultRoute(netstatOutput: String) -> Bool {
        for rawLine in netstatOutput.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 4 else { continue }
            let destination = String(parts[0])
            let flags = String(parts[2])
            let netif = String(parts[3]).lowercased()

            guard destination == "default", flags.contains("U") else { continue }
            if !netif.hasPrefix("utun")
                && !netif.hasPrefix("lo")
                && !netif.hasPrefix("gif")
                && !netif.hasPrefix("stf") {
                return true
            }
        }
        return false
    }

    /// 安装严格 +1 bit 非冲突拆分覆盖路由指向守护 `utun` 接口：
    /// 绝不安装 `0.0.0.0/1`、绝不覆写 `default -> en0`、`127.0.0.0/8`、DHCP `0.0.0.0/8` 或组播路由。
    func installOverrideRoutes(interfaceName: String) -> RouteInstallOutcome {
        var newlyInstalledV4: Set<String> = []
        var newlyInstalledV6: Set<String> = []
        var failed: [String] = []

        // 1. 安装 IPv4 拆分覆盖路由
        for cidr in GuardianRouteTable.ipv4OverrideCIDRs {
            guard isSafeOverrideCIDR(cidr, isIPv6: false) else { continue }
            if addOrReplaceRoute(cidr: cidr, interfaceName: interfaceName, isIPv6: false) {
                newlyInstalledV4.insert(cidr)
            } else {
                failed.append(cidr)
            }
        }

        // 2. 仅当宿主机存在非 TUN IPv6 默认路由时，才安装 IPv6 拆分覆盖路由
        let shouldInstallV6 = hasNonTUNIPv6DefaultRoute()
        if shouldInstallV6 {
            for cidr in GuardianRouteTable.ipv6OverrideCIDRs {
                guard isSafeOverrideCIDR(cidr, isIPv6: true) else { continue }
                if addOrReplaceRoute(cidr: cidr, interfaceName: interfaceName, isIPv6: true) {
                    newlyInstalledV6.insert(cidr)
                } else {
                    failed.append(cidr)
                }
            }
        } else {
            // 若此前安装过 IPv6 覆盖路由而当前已无非 TUN IPv6 默认路由，清理之
            removeIPv6RoutesOnly()
        }

        lock.lock()
        installedIPv4CIDRs = newlyInstalledV4
        installedIPv6CIDRs = newlyInstalledV6
        currentInterfaceName = interfaceName
        lock.unlock()

        return RouteInstallOutcome(
            ipv4Installed: !newlyInstalledV4.isEmpty && failed.isEmpty,
            ipv6Installed: !newlyInstalledV6.isEmpty,
            interfaceName: interfaceName,
            failedCIDRs: failed
        )
    }

    /// 彻底卸载全部已安装（及潜在残留）的守护 IPv4 / IPv6 覆盖路由
    func disengageAllRoutes() {
        lock.lock()
        let v4ToRemove = installedIPv4CIDRs.union(GuardianRouteTable.ipv4OverrideCIDRs)
        let v6ToRemove = installedIPv6CIDRs.union(GuardianRouteTable.ipv6OverrideCIDRs)
        installedIPv4CIDRs.removeAll()
        installedIPv6CIDRs.removeAll()
        currentInterfaceName = nil
        lock.unlock()

        for cidr in v4ToRemove.sorted() {
            _ = runCommand(executable: "/sbin/route", arguments: ["-n", "delete", "-net", cidr])
        }
        for cidr in v6ToRemove.sorted() {
            _ = runCommand(executable: "/sbin/route", arguments: ["-n", "delete", "-inet6", "-net", cidr])
        }
    }

    /// 刷新 macOS 系统 DNS 缓存，清除残留的 Clash Fake-IP（198.18.x.x）
    func flushSystemDNSCache() {
        _ = runCommand(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"])
        _ = runCommand(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
    }

    // MARK: - Private Helpers

    private func removeIPv6RoutesOnly() {
        lock.lock()
        let v6ToRemove = installedIPv6CIDRs
        installedIPv6CIDRs.removeAll()
        lock.unlock()

        for cidr in v6ToRemove.sorted() {
            _ = runCommand(executable: "/sbin/route", arguments: ["-n", "delete", "-inet6", "-net", cidr])
        }
    }

    private func isSafeOverrideCIDR(_ cidr: String, isIPv6: Bool) -> Bool {
        if isIPv6 {
            return cidr.hasSuffix("/2")
        }
        let forbidden: Set<String> = [
            "0.0.0.0/0",
            "0.0.0.0/1",
            "0.0.0.0/8",
            "127.0.0.0/8",
            "224.0.0.0/4",
            "default"
        ]
        return !forbidden.contains(cidr)
    }

    private func addOrReplaceRoute(cidr: String, interfaceName: String, isIPv6: Bool) -> Bool {
        let baseArgs: [String] = isIPv6
            ? ["-n", "add", "-inet6", "-net", cidr, "-interface", interfaceName]
            : ["-n", "add", "-net", cidr, "-interface", interfaceName]

        if runCommand(executable: "/sbin/route", arguments: baseArgs) == 0 {
            return true
        }

        // 若路由已存在（例如旧 utun 残留），删除后重新安装
        let delArgs: [String] = isIPv6
            ? ["-n", "delete", "-inet6", "-net", cidr]
            : ["-n", "delete", "-net", cidr]
        _ = runCommand(executable: "/sbin/route", arguments: delArgs)
        return runCommand(executable: "/sbin/route", arguments: baseArgs) == 0
    }

    private func runCommand(executable: String, arguments: [String]) -> Int32 {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
            process.waitUntilExit()
            return process.terminationStatus
        } catch {
            return -1
        }
    }

    private func runCommandCapture(executable: String, arguments: [String]) -> (exitCode: Int32, stdout: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        let stdoutPipe = Pipe()
        process.standardOutput = stdoutPipe
        process.standardError = FileHandle.nullDevice

        do {
            try process.run()
            let data = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let text = String(data: data, encoding: .utf8) ?? ""
            return (process.terminationStatus, text)
        } catch {
            return (-1, "")
        }
    }
}
