import Foundation
import Darwin
import os
import RouteGuardCore

struct RouteInstallOutcome: Equatable, Sendable {
    let ipv4Installed: Bool
    let ipv6Installed: Bool
    let interfaceName: String
    let failedCIDRs: [String]
    let errorDiagnostics: [String]

    init(
        ipv4Installed: Bool,
        ipv6Installed: Bool,
        interfaceName: String,
        failedCIDRs: [String],
        errorDiagnostics: [String] = []
    ) {
        self.ipv4Installed = ipv4Installed
        self.ipv6Installed = ipv6Installed
        self.interfaceName = interfaceName
        self.failedCIDRs = failedCIDRs
        self.errorDiagnostics = errorDiagnostics
    }
}

/// 严格管理守护 +1 bit 非冲突拆分覆盖路由与系统 DNS 缓存刷新
final class RouteController: @unchecked Sendable {
    private let logger = Logger(subsystem: "com.routeguard.daemon", category: "routes")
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

    var installedInterfaceName: String? {
        lock.lock()
        defer { lock.unlock() }
        return currentInterfaceName
    }

    /// 检查指定网络接口当前是否处于 UP & RUNNING 状态
    func isInterfaceUpAndRunning(_ interfaceName: String) -> Bool {
        guard !interfaceName.isEmpty else { return false }
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddrPtr) == 0, let firstAddr = ifaddrPtr else {
            return false
        }
        defer { freeifaddrs(ifaddrPtr) }

        var cursor: UnsafeMutablePointer<ifaddrs>? = firstAddr
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let cName = current.pointee.ifa_name else { continue }
            if Self.decodeCString(cName) == interfaceName {
                let flags = Int32(current.pointee.ifa_flags)
                if (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0 {
                    return true
                }
            }
        }
        return false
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
            let name = Self.decodeCString(cName)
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

    /// 核对内核 IPv4 路由表中全部守护覆盖路由是否仍然完整指向目标 `utun` 接口
    func areIPv4OverrideRoutesIntact(interfaceName: String) -> Bool {
        guard isInterfaceUpAndRunning(interfaceName) else { return false }
        let output = runCommandCapture(executable: "/usr/sbin/netstat", arguments: ["-rn", "-f", "inet"])
        guard output.exitCode == 0 else { return false }
        let expected = GuardianRouteTable.ipv4OverrideCIDRs.filter { isSafeOverrideCIDR($0, isIPv6: false) }
        return Self.parseIPv4OverrideRoutesIntact(
            netstatOutput: output.stdout,
            interfaceName: interfaceName,
            expectedCIDRs: expected
        )
    }

    static func parseIPv4OverrideRoutesIntact(
        netstatOutput: String,
        interfaceName: String,
        expectedCIDRs: [String]
    ) -> Bool {
        struct CanonicalCIDR: Hashable {
            let network: UInt32
            let prefix: Int
        }

        func parseCIDR(_ token: String, allowAbbreviated: Bool) -> CanonicalCIDR? {
            let parts = token.split(separator: "/", maxSplits: 1)
            let ipPart = String(parts[0])
            let octets = ipPart.split(separator: ".").compactMap { UInt32($0) }
            guard !octets.isEmpty, octets.count <= 4, octets.allSatisfy({ $0 <= 255 }) else {
                return nil
            }
            if !allowAbbreviated && octets.count != 4 {
                return nil
            }

            let prefix: Int
            if parts.count == 2 {
                guard let parsed = Int(parts[1]), (1...32).contains(parsed) else { return nil }
                prefix = parsed
            } else {
                guard allowAbbreviated else { return nil }
                switch octets.count {
                case 1: prefix = 8
                case 2: prefix = 16
                case 3: prefix = 24
                default: prefix = 32
                }
            }

            let o0 = octets[0]
            let o1 = octets.count > 1 ? octets[1] : 0
            let o2 = octets.count > 2 ? octets[2] : 0
            let o3 = octets.count > 3 ? octets[3] : 0
            let rawIP = (o0 << 24) | (o1 << 16) | (o2 << 8) | o3
            let mask: UInt32 = prefix == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - prefix))
            return CanonicalCIDR(network: rawIP & mask, prefix: prefix)
        }

        let expectedSet = Set(expectedCIDRs.compactMap { parseCIDR($0, allowAbbreviated: false) })
        guard !expectedSet.isEmpty, expectedSet.count == expectedCIDRs.count else {
            return false
        }

        var activeOnInterface = Set<CanonicalCIDR>()
        for rawLine in netstatOutput.split(separator: "\n") {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty else { continue }
            let parts = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard parts.count >= 4 else { continue }

            let destination = String(parts[0])
            let flags = String(parts[2])
            let netif = String(parts[3])
            guard netif == interfaceName, flags.contains("U"), !flags.contains("H") else { continue }
            if let parsed = parseCIDR(destination, allowAbbreviated: true) {
                activeOnInterface.insert(parsed)
            }
        }

        return expectedSet.isSubset(of: activeOnInterface)
    }

    /// 安装严格 +1 bit 非冲突拆分覆盖路由指向守护 `utun` 接口：
    /// 绝不安装 `0.0.0.0/1`、绝不覆写 `default -> en0`、`127.0.0.0/8`、DHCP `0.0.0.0/8` 或组播路由。
    func installOverrideRoutes(interfaceName: String, preferChangeFirst: Bool = false) -> RouteInstallOutcome {
        guard isInterfaceUpAndRunning(interfaceName) else {
            return RouteInstallOutcome(
                ipv4Installed: false,
                ipv6Installed: false,
                interfaceName: interfaceName,
                failedCIDRs: ["interface-down:\(interfaceName)"],
                errorDiagnostics: ["Interface \(interfaceName) is not UP & RUNNING"]
            )
        }

        let safeIPv4CIDRs = GuardianRouteTable.ipv4OverrideCIDRs.filter { isSafeOverrideCIDR($0, isIPv6: false) }
        struct BatchResult: Sendable {
            var installed: Set<String> = []
            var failed: [String] = []
            var diagnostics: [String] = []
        }

        // 1. 优先单次 /bin/sh -c 批量安装全部 IPv4 拆分覆盖路由（~20ms），失败时回退逐条安装收集精确诊断
        var newlyInstalledV4: Set<String> = []
        var failedV4: [String] = []
        var diagnosticsV4: [String] = []

        if !safeIPv4CIDRs.isEmpty,
           installOverrideRoutesBatch(
               cidrs: safeIPv4CIDRs,
               interfaceName: interfaceName,
               isIPv6: false,
               preferChangeFirst: preferChangeFirst
           ),
           areIPv4OverrideRoutesIntact(interfaceName: interfaceName) {
            newlyInstalledV4 = Set(safeIPv4CIDRs)
        } else {
            let v4Lock = OSAllocatedUnfairLock(initialState: BatchResult())
            DispatchQueue.concurrentPerform(iterations: safeIPv4CIDRs.count) { index in
                let cidr = safeIPv4CIDRs[index]
                let result = self.addOrReplaceRoute(
                    cidr: cidr,
                    interfaceName: interfaceName,
                    isIPv6: false,
                    preferChangeFirst: preferChangeFirst
                )
                v4Lock.withLock { state in
                    if result.ok {
                        state.installed.insert(cidr)
                    } else {
                        state.failed.append(cidr)
                        if let detail = result.errorDetail {
                            state.diagnostics.append(detail)
                        }
                    }
                }
            }
            let v4Batch = v4Lock.withLock { $0 }
            newlyInstalledV4 = v4Batch.installed
            failedV4 = v4Batch.failed.sorted()
            diagnosticsV4 = v4Batch.diagnostics.sorted()
        }

        // 2. 全部 IPv4 覆盖路由落盘后，再检测宿主机非 TUN IPv6 默认路由并批量安装 IPv6 覆盖路由
        let shouldInstallV6 = hasNonTUNIPv6DefaultRoute()
        var newlyInstalledV6: Set<String> = []
        var failedV6: [String] = []
        var diagnosticsV6: [String] = []
        if shouldInstallV6 {
            let safeIPv6CIDRs = GuardianRouteTable.ipv6OverrideCIDRs.filter { isSafeOverrideCIDR($0, isIPv6: true) }
            if !safeIPv6CIDRs.isEmpty,
               installOverrideRoutesBatch(
                   cidrs: safeIPv6CIDRs,
                   interfaceName: interfaceName,
                   isIPv6: true,
                   preferChangeFirst: preferChangeFirst
               ) {
                newlyInstalledV6 = Set(safeIPv6CIDRs)
            } else {
                let v6Lock = OSAllocatedUnfairLock(initialState: BatchResult())
                DispatchQueue.concurrentPerform(iterations: safeIPv6CIDRs.count) { index in
                    let cidr = safeIPv6CIDRs[index]
                    let result = self.addOrReplaceRoute(
                        cidr: cidr,
                        interfaceName: interfaceName,
                        isIPv6: true,
                        preferChangeFirst: preferChangeFirst
                    )
                    v6Lock.withLock { state in
                        if result.ok {
                            state.installed.insert(cidr)
                        } else {
                            state.failed.append(cidr)
                            if let detail = result.errorDetail {
                                state.diagnostics.append(detail)
                            }
                        }
                    }
                }
                let v6Batch = v6Lock.withLock { $0 }
                newlyInstalledV6 = v6Batch.installed
                failedV6 = v6Batch.failed.sorted()
                diagnosticsV6 = v6Batch.diagnostics.sorted()
            }
        } else {
            // 若此前安装过 IPv6 覆盖路由而当前已无非 TUN IPv6 默认路由，清理之
            removeIPv6RoutesOnly()
        }

        // 3. 返回前二次校验目标守护 utun 依然 UP & RUNNING（防止安装中途 mihomo 退出）
        let interfaceStillUp = isInterfaceUpAndRunning(interfaceName)
        if !interfaceStillUp {
            failedV4.append("interface-down:\(interfaceName)")
            diagnosticsV4.append("Interface \(interfaceName) went down during route installation")
        }

        let ipv4OK = interfaceStillUp
            && !safeIPv4CIDRs.isEmpty
            && newlyInstalledV4.count == safeIPv4CIDRs.count
            && failedV4.isEmpty
        let ipv6OK = interfaceStillUp
            && shouldInstallV6
            && !newlyInstalledV6.isEmpty
            && failedV6.isEmpty

        lock.lock()
        installedIPv4CIDRs = newlyInstalledV4
        installedIPv6CIDRs = newlyInstalledV6
        currentInterfaceName = ipv4OK ? interfaceName : nil
        lock.unlock()

        if !interfaceStillUp {
            disengageAllRoutes()
        }

        return RouteInstallOutcome(
            ipv4Installed: ipv4OK,
            ipv6Installed: ipv6OK,
            interfaceName: interfaceName,
            failedCIDRs: failedV4 + failedV6,
            errorDiagnostics: diagnosticsV4 + diagnosticsV6
        )
    }

    /// 彻底卸载全部已安装（及潜在残留）的守护 IPv4 / IPv6 覆盖路由
    func disengageAllRoutes() {
        lock.lock()
        let v4ToRemove = installedIPv4CIDRs.union(GuardianRouteTable.ipv4OverrideCIDRs).sorted()
        let v6ToRemove = installedIPv6CIDRs.union(GuardianRouteTable.ipv6OverrideCIDRs).sorted()
        installedIPv4CIDRs.removeAll()
        installedIPv6CIDRs.removeAll()
        currentInterfaceName = nil
        lock.unlock()

        let deleteOps: [(cidr: String, isIPv6: Bool)] =
            v4ToRemove.map { ($0, false) } + v6ToRemove.map { ($0, true) }
        guard !deleteOps.isEmpty else { return }

        if deleteRoutesBatch(ops: deleteOps) {
            return
        }

        DispatchQueue.concurrentPerform(iterations: deleteOps.count) { index in
            let op = deleteOps[index]
            let args: [String] = op.isIPv6
                ? ["-n", "delete", "-inet6", "-net", op.cidr]
                : ["-n", "delete", "-net", op.cidr]
            _ = self.runCommand(executable: "/sbin/route", arguments: args)
        }
    }

    /// 刷新 macOS 系统 DNS 缓存，清除残留的 Clash Fake-IP（198.18.x.x）
    func flushSystemDNSCache() {
        let dscache = runCommandWithStderr(executable: "/usr/bin/dscacheutil", arguments: ["-flushcache"])
        if dscache.exitCode != 0 {
            logger.warning("dscacheutil -flushcache failed: exit=\(dscache.exitCode) stderr=\(dscache.stderr, privacy: .public)")
        }
        let killall = runCommandWithStderr(executable: "/usr/bin/killall", arguments: ["-HUP", "mDNSResponder"])
        if killall.exitCode != 0 && !killall.stderr.contains("No matching processes") {
            logger.warning("killall -HUP mDNSResponder failed: exit=\(killall.exitCode) stderr=\(killall.stderr, privacy: .public)")
        }
    }

    // MARK: - Private Helpers

    private func removeIPv6RoutesOnly() {
        lock.lock()
        let v6ToRemove = installedIPv6CIDRs.sorted()
        installedIPv6CIDRs.removeAll()
        lock.unlock()

        guard !v6ToRemove.isEmpty else { return }
        if deleteRoutesBatch(ops: v6ToRemove.map { ($0, true) }) {
            return
        }
        DispatchQueue.concurrentPerform(iterations: v6ToRemove.count) { index in
            _ = self.runCommand(executable: "/sbin/route", arguments: ["-n", "delete", "-inet6", "-net", v6ToRemove[index]])
        }
    }

    private func isValidInterfaceName(_ interfaceName: String) -> Bool {
        !interfaceName.isEmpty
            && interfaceName.allSatisfy { $0.isASCII && ($0.isLetter || $0.isNumber) }
    }

    private func isValidCIDRToken(_ cidr: String) -> Bool {
        let allowed = CharacterSet(charactersIn: "0123456789abcdefABCDEF.:/")
        return !cidr.isEmpty && cidr.unicodeScalars.allSatisfy { allowed.contains($0) }
    }

    private func installOverrideRoutesBatch(
        cidrs: [String],
        interfaceName: String,
        isIPv6: Bool,
        preferChangeFirst: Bool
    ) -> Bool {
        guard !cidrs.isEmpty,
              isValidInterfaceName(interfaceName),
              cidrs.allSatisfy(isValidCIDRToken) else {
            return false
        }

        let familyFlag = isIPv6 ? "-inet6 " : ""
        var scriptLines: [String] = ["rc=0"]
        for cidr in cidrs {
            let addCmd = "/sbin/route -n add \(familyFlag)-net '\(cidr)' -interface '\(interfaceName)' >/dev/null 2>&1"
            let changeCmd = "/sbin/route -n change \(familyFlag)-net '\(cidr)' -interface '\(interfaceName)' >/dev/null 2>&1"
            let delCmd = "/sbin/route -n delete \(familyFlag)-net '\(cidr)' >/dev/null 2>&1"
            if preferChangeFirst {
                scriptLines.append("\(changeCmd) || \(addCmd) || { \(delCmd); \(addCmd); } || rc=1")
            } else {
                scriptLines.append("\(addCmd) || \(changeCmd) || { \(delCmd); \(addCmd); } || rc=1")
            }
        }
        scriptLines.append("exit $rc")

        return runCommand(executable: "/bin/sh", arguments: ["-c", scriptLines.joined(separator: "\n")]) == 0
    }

    private func deleteRoutesBatch(ops: [(cidr: String, isIPv6: Bool)]) -> Bool {
        guard !ops.isEmpty, ops.allSatisfy({ isValidCIDRToken($0.cidr) }) else {
            return false
        }

        let scriptLines = ops.map { op -> String in
            let familyFlag = op.isIPv6 ? "-inet6 " : ""
            return "/sbin/route -n delete \(familyFlag)-net '\(op.cidr)' >/dev/null 2>&1 || true"
        }
        return runCommand(executable: "/bin/sh", arguments: ["-c", scriptLines.joined(separator: "\n")]) == 0
    }

    private func isSafeOverrideCIDR(_ cidr: String, isIPv6: Bool) -> Bool {
        if isIPv6 {
            return cidr.hasSuffix("/2")
        }
        let parts = cidr.split(separator: "/", maxSplits: 1)
        guard parts.count == 2, let prefix = Int(parts[1]), (1...32).contains(prefix) else {
            return false
        }
        let octets = parts[0].split(separator: ".").compactMap { UInt32($0) }
        guard octets.count == 4, octets.allSatisfy({ $0 <= 255 }) else {
            return false
        }

        let rawIP = (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]
        let mask: UInt32 = prefix == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - prefix))
        let start = rawIP & mask
        let end = start | ~mask

        func overlaps(_ aStart: UInt32, _ aEnd: UInt32, _ bStart: UInt32, _ bEnd: UInt32) -> Bool {
            aStart <= bEnd && bStart <= aEnd
        }

        // 绝不重叠 0.0.0.0/8 (DHCP)、127.0.0.0/8 (Loopback)、224.0.0.0/3 (组播与保留段)
        if overlaps(start, end, 0x0000_0000, 0x00FF_FFFF) { return false }
        if overlaps(start, end, 0x7F00_0000, 0x7FFF_FFFF) { return false }
        if overlaps(start, end, 0xE000_0000, 0xFFFF_FFFF) { return false }
        return true
    }

    private func addOrReplaceRoute(
        cidr: String,
        interfaceName: String,
        isIPv6: Bool,
        preferChangeFirst: Bool = false
    ) -> (ok: Bool, errorDetail: String?) {
        let addArgs: [String] = isIPv6
            ? ["-n", "add", "-inet6", "-net", cidr, "-interface", interfaceName]
            : ["-n", "add", "-net", cidr, "-interface", interfaceName]
        let changeArgs: [String] = isIPv6
            ? ["-n", "change", "-inet6", "-net", cidr, "-interface", interfaceName]
            : ["-n", "change", "-net", cidr, "-interface", interfaceName]
        let delArgs: [String] = isIPv6
            ? ["-n", "delete", "-inet6", "-net", cidr]
            : ["-n", "delete", "-net", cidr]

        func formatFailure(_ op: String, _ res: (exitCode: Int32, stderr: String)) -> String {
            let errPart = res.stderr.isEmpty ? "" : " (\(res.stderr))"
            return "\(cidr)[\(op)]: exit=\(res.exitCode)\(errPart)"
        }

        if preferChangeFirst {
            // 优先原子 route change 切换至新接口（零空窗）
            if runCommandWithStderr(executable: "/sbin/route", arguments: changeArgs).exitCode == 0 {
                return (true, nil)
            }
            if runCommandWithStderr(executable: "/sbin/route", arguments: addArgs).exitCode == 0 {
                return (true, nil)
            }
            _ = runCommandWithStderr(executable: "/sbin/route", arguments: delArgs)
            let retryAdd = runCommandWithStderr(executable: "/sbin/route", arguments: addArgs)
            if retryAdd.exitCode == 0 {
                return (true, nil)
            }
            return (false, formatFailure("add", retryAdd))
        }

        if runCommandWithStderr(executable: "/sbin/route", arguments: addArgs).exitCode == 0 {
            return (true, nil)
        }

        // 处理 EEXIST（旧运行/中断切换残留路由）：优先原子 route change 覆盖，避免 delete+add 空窗
        if runCommandWithStderr(executable: "/sbin/route", arguments: changeArgs).exitCode == 0 {
            return (true, nil)
        }

        // 若内核拒绝原地修改（例如网关类型不兼容），删后重建
        _ = runCommandWithStderr(executable: "/sbin/route", arguments: delArgs)
        let retryAdd = runCommandWithStderr(executable: "/sbin/route", arguments: addArgs)
        if retryAdd.exitCode == 0 {
            return (true, nil)
        }
        return (false, formatFailure("add", retryAdd))
    }

    private func runCommand(executable: String, arguments: [String]) -> Int32 {
        runCommandWithStderr(executable: executable, arguments: arguments).exitCode
    }

    private func runCommandWithStderr(executable: String, arguments: [String]) -> (exitCode: Int32, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        let stderrPipe = Pipe()
        process.standardError = stderrPipe

        do {
            try process.run()
            let errData = stderrPipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            let errText = String(decoding: errData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            return (process.terminationStatus, errText)
        } catch {
            return (-1, error.localizedDescription)
        }
    }

    private static func decodeCString(_ cString: UnsafePointer<CChar>) -> String {
        let length = strlen(cString)
        return cString.withMemoryRebound(to: UInt8.self, capacity: length) { ptr in
            String(decoding: UnsafeBufferPointer(start: ptr, count: length), as: UTF8.self)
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
