import Foundation
import Darwin

public struct BypassScanContext: Sendable {
    public var apps: [ManagedApp]
    public var tunAddresses: [String]
    public var clashAPIURL: String

    public init(apps: [ManagedApp], tunAddresses: [String] = [], clashAPIURL: String = "") {
        self.apps = apps
        // 显式值拷贝每个 String，杜绝共享引用（K2）
        self.tunAddresses = tunAddresses.map { String($0) }
        self.clashAPIURL = clashAPIURL
    }
}

public struct BypassScanResult: Equatable, Sendable {
    public var findings: [BypassFinding]
    public var emittedAlerts: [AlertRecord]
    public var scannedAt: Date

    public init(
        findings: [BypassFinding] = [],
        emittedAlerts: [AlertRecord] = [],
        scannedAt: Date = Date()
    ) {
        self.findings = findings
        self.emittedAlerts = emittedAlerts
        self.scannedAt = scannedAt
    }
}

public struct ParsedLsofSocket: Equatable, Sendable {
    public var command: String
    public var pid: Int32
    public var protocolName: String
    public var localEndpoint: String
    public var remoteEndpoint: String
    public var localIP: String
    public var remoteIP: String
    public var state: String?

    public init(
        command: String,
        pid: Int32,
        protocolName: String,
        localEndpoint: String,
        remoteEndpoint: String,
        localIP: String,
        remoteIP: String,
        state: String? = nil
    ) {
        self.command = command
        self.pid = pid
        self.protocolName = protocolName
        self.localEndpoint = localEndpoint
        self.remoteEndpoint = remoteEndpoint
        self.localIP = localIP
        self.remoteIP = remoteIP
        self.state = state
    }
}

/// 并发安全的旁路直连巡检器（K2 防护：actor 隔离、零 `@unchecked Sendable`、零原始指针跨边界）
public actor BypassInspector {
    public typealias LsofRunner = @Sendable () async throws -> String
    public typealias ProcessPathResolver = @Sendable (Int32) -> String?
    public typealias ActiveTUNIPsProvider = @Sendable ([String]) -> Set<String>

    public static let defaultScanIntervalSeconds: TimeInterval = 20.0
    public static let defaultAlertCooldownSeconds: TimeInterval = 300.0

    private let lsofRunner: LsofRunner
    private let processPathResolver: ProcessPathResolver
    private let activeTUNIPsProvider: ActiveTUNIPsProvider
    public let alertCooldownSeconds: TimeInterval

    private var lastAlertByAppID: [String: Date] = [:]
    private var scanTask: Task<Void, Never>?

    public init(
        alertCooldownSeconds: TimeInterval = BypassInspector.defaultAlertCooldownSeconds,
        lsofRunner: LsofRunner? = nil,
        processPathResolver: ProcessPathResolver? = nil,
        activeTUNIPsProvider: ActiveTUNIPsProvider? = nil
    ) {
        self.alertCooldownSeconds = max(0, alertCooldownSeconds)
        self.lsofRunner = lsofRunner ?? Self.defaultRunLsof
        self.processPathResolver = processPathResolver ?? Self.defaultResolveProcessPath
        self.activeTUNIPsProvider = activeTUNIPsProvider ?? { configured in
            Self.activeTUNLocalIPs(configuredAddresses: configured)
        }
    }

    deinit {
        scanTask?.cancel()
    }

    // MARK: - TUN Interface Delegation (K2 Safe Value Snapshots)

    public static func isTUNInterfaceActive(
        excludingAddresses: Set<String> = GuardianRouteTable.guardianSelfTUNIPs
    ) -> Bool {
        TUNInterfaceInspector.isTUNInterfaceActive(excludingAddresses: excludingAddresses)
    }

    /// 对输入 `configuredAddresses` 强制执行值拷贝快照后再迭代，并过滤守护自用 TUN 地址（K2）
    public static func activeTUNLocalIPs(
        configuredAddresses: [String] = [],
        excludingAddresses: Set<String> = GuardianRouteTable.guardianSelfTUNIPs
    ) -> Set<String> {
        let localSnapshot: [String] = configuredAddresses.map { String($0) }
        return TUNInterfaceInspector.activeTUNLocalIPs(
            configuredAddresses: localSnapshot,
            excludingAddresses: excludingAddresses
        )
    }

    // MARK: - Periodic Scheduling (20s Default)

    public func startPeriodicScan(
        intervalSeconds: TimeInterval = BypassInspector.defaultScanIntervalSeconds,
        database: DatabaseManager? = nil,
        contextProvider: @escaping @Sendable () async -> BypassScanContext,
        onResult: (@Sendable (BypassScanResult) async -> Void)? = nil
    ) {
        scanTask?.cancel()
        let clampedInterval = max(1.0, intervalSeconds)
        scanTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let context = await contextProvider()
                let result = await self.scan(
                    apps: context.apps,
                    tunAddresses: context.tunAddresses,
                    clashAPIURL: context.clashAPIURL,
                    database: database,
                    now: Date()
                )
                if let onResult {
                    await onResult(result)
                }
                let nanos = UInt64(clampedInterval * 1_000_000_000)
                try? await Task.sleep(nanoseconds: nanos)
            }
        }
    }

    public func stopPeriodicScan() {
        scanTask?.cancel()
        scanTask = nil
    }

    public func resetCooldowns() {
        lastAlertByAppID.removeAll()
    }

    // MARK: - Bypass Scan

    public func scan(
        apps: [ManagedApp],
        health: HealthStatus,
        clashAPIURL: String = "",
        database: DatabaseManager? = nil,
        now: Date = Date()
    ) async -> BypassScanResult {
        // 显式值拷贝 health.tunAddresses，避免任何共享状态竞态（K2）
        let tunAddressesSnapshot = health.tunAddresses.map { String($0) }
        return await scan(
            apps: apps,
            tunAddresses: tunAddressesSnapshot,
            clashAPIURL: clashAPIURL,
            database: database,
            now: now
        )
    }

    public func scan(
        apps: [ManagedApp],
        tunAddresses: [String] = [],
        clashAPIURL: String = "",
        database: DatabaseManager? = nil,
        now: Date = Date()
    ) async -> BypassScanResult {
        let enabledApps = apps.filter { $0.enabled }
        guard !enabledApps.isEmpty else {
            return BypassScanResult(findings: [], emittedAlerts: [], scannedAt: now)
        }

        // K2：在进入任何异步或系统调用前先值拷贝快照
        let tunSnapshot: [String] = tunAddresses.map { String($0) }
        let activeTUNIPs = activeTUNIPsProvider(tunSnapshot)

        let rawOutput: String
        do {
            rawOutput = try await lsofRunner()
        } catch {
            return BypassScanResult(findings: [], emittedAlerts: [], scannedAt: now)
        }

        let parsedSockets = Self.parseLsofOutput(rawOutput)
        let clashControllerEndpoint = Self.extractControllerHostPort(from: clashAPIURL)

        var pidPathCache: [Int32: String?] = [:]
        var findings: [BypassFinding] = []
        var seenFindingIDs: Set<String> = []

        for socket in parsedSockets {
            guard Self.shouldInspectSocket(
                socket,
                activeTUNIPs: activeTUNIPs,
                clashControllerEndpoint: clashControllerEndpoint
            ) else {
                continue
            }

            let resolvedPath: String?
            if let cached = pidPathCache[socket.pid] {
                resolvedPath = cached
            } else {
                let path = processPathResolver(socket.pid)
                pidPathCache[socket.pid] = path
                resolvedPath = path
            }

            if let resolvedPath, Self.isClashOrSystemPath(resolvedPath) {
                continue
            }

            guard let matchedApp = Self.matchEnabledApp(
                command: socket.command,
                processPath: resolvedPath,
                enabledApps: enabledApps
            ) else {
                continue
            }

            let finding = BypassFinding(
                appID: matchedApp.id,
                appName: matchedApp.name,
                pid: socket.pid,
                processName: socket.command,
                localAddress: socket.localEndpoint,
                remoteAddress: socket.remoteEndpoint,
                protocolName: socket.protocolName,
                detectedAt: now
            )
            if seenFindingIDs.insert(finding.id).inserted {
                findings.append(finding)
            }
        }

        // 每应用 5 分钟告警冷却
        var emittedAlerts: [AlertRecord] = []
        var findingsByApp: [String: [BypassFinding]] = [:]
        for finding in findings {
            findingsByApp[finding.appID, default: []].append(finding)
        }

        for app in enabledApps {
            guard let appFindings = findingsByApp[app.id], let first = appFindings.first else {
                continue
            }
            if let lastAlert = lastAlertByAppID[app.id],
               now.timeIntervalSince(lastAlert) < alertCooldownSeconds {
                continue
            }
            lastAlertByAppID[app.id] = now

            let extraCount = appFindings.count > 1 ? " 等 \(appFindings.count) 条连接" : ""
            let detail = "\(first.appName)（PID \(first.pid)）疑似绕过 TUN 直连：\(first.protocolName) \(first.localAddress) -> \(first.remoteAddress)\(extraCount)"
            let alert = AlertRecord(
                timestamp: now,
                appID: app.id,
                type: .bypassSuspected,
                detail: detail
            )
            if let database, let persisted = try? await database.insertAlert(alert) {
                emittedAlerts.append(persisted)
            } else {
                emittedAlerts.append(alert)
            }
        }

        return BypassScanResult(findings: findings, emittedAlerts: emittedAlerts, scannedAt: now)
    }

    // MARK: - lsof Parsing & Filtering (Pure Value Functions)

    public static func parseLsofOutput(_ output: String) -> [ParsedLsofSocket] {
        var results: [ParsedLsofSocket] = []
        for rawLine in output.split(whereSeparator: \.isNewline) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard !line.isEmpty else { continue }

            let tokens = line.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
            guard tokens.count >= 6 else { continue }
            if tokens[0] == "COMMAND" && tokens[1] == "PID" {
                continue
            }
            guard let pid = Int32(tokens[1]), pid > 0 else { continue }

            // 定位 NODE 列（TCP / UDP）
            var nodeIndex: Int?
            for idx in 4..<tokens.count {
                let upper = tokens[idx].uppercased()
                if upper == "TCP" || upper == "UDP" {
                    nodeIndex = idx
                    break
                }
            }
            guard let nodeIdx = nodeIndex, nodeIdx + 1 < tokens.count else { continue }

            let proto = tokens[nodeIdx].uppercased()
            let nameToken = tokens[nodeIdx + 1]
            let stateToken: String? = (nodeIdx + 2 < tokens.count) ? tokens[nodeIdx + 2] : nil

            // 必须包含远端对端（过滤 LISTEN、*:*、未连接 UDP 等无对端项）
            guard let arrowRange = nameToken.range(of: "->") else { continue }
            let localEndpoint = String(nameToken[..<arrowRange.lowerBound])
            let remoteEndpoint = String(nameToken[arrowRange.upperBound...])
            guard !localEndpoint.isEmpty, !remoteEndpoint.isEmpty else { continue }
            guard !localEndpoint.contains("*"), !remoteEndpoint.contains("*") else { continue }

            let normalizedState = stateToken?
                .trimmingCharacters(in: CharacterSet(charactersIn: "()"))
                .uppercased()

            if proto == "TCP" {
                // 过滤非 ESTABLISHED / LISTEN / CLOSE_WAIT 等非活跃出站状态
                guard normalizedState == "ESTABLISHED" else { continue }
            } else if let normalizedState, !normalizedState.isEmpty {
                if normalizedState == "LISTEN" || normalizedState == "CLOSED" {
                    continue
                }
            }

            let localIP = extractIP(from: localEndpoint)
            let remoteIP = extractIP(from: remoteEndpoint)
            guard !localIP.isEmpty, !remoteIP.isEmpty else { continue }

            let command = unescapeLsofCommand(tokens[0])
            results.append(ParsedLsofSocket(
                command: command,
                pid: pid,
                protocolName: proto,
                localEndpoint: localEndpoint,
                remoteEndpoint: remoteEndpoint,
                localIP: localIP,
                remoteIP: remoteIP,
                state: normalizedState
            ))
        }
        return results
    }

    internal static func shouldInspectSocket(
        _ socket: ParsedLsofSocket,
        activeTUNIPs: Set<String>,
        clashControllerEndpoint: String?
    ) -> Bool {
        // 1. 过滤 Clash 自身进程
        if isClashCommandName(socket.command) {
            return false
        }

        // 2. 过滤已知 Clash 控制口 socket
        if let clashControllerEndpoint,
           (socket.localEndpoint == clashControllerEndpoint || socket.remoteEndpoint == clashControllerEndpoint) {
            return false
        }

        // 3. 过滤回环地址（127.0.0.0/8, ::1, localhost）
        if isLoopbackAddress(socket.localIP) || isLoopbackAddress(socket.remoteIP) {
            return false
        }

        // 4. 过滤未指定/组播/链路本地地址
        if isUnspecifiedOrMulticast(socket.localIP) || isUnspecifiedOrMulticast(socket.remoteIP) {
            return false
        }

        // 5. 过滤 Clash Fake-IP 网段（198.18.0.0/15）
        if isClashFakeIP(socket.localIP) || isClashFakeIP(socket.remoteIP) {
            return false
        }

        // 6. 过滤 Guardian TUN 网段（198.20.0.0/16）及守护 IPv6
        if isGuardianTUNAddress(socket.localIP) || isGuardianTUNAddress(socket.remoteIP) {
            return false
        }

        // 7. 过滤已绑定在活跃 VPN TUN 本地 IP 上的正常隧道连接
        if activeTUNIPs.contains(socket.localIP) || activeTUNIPs.contains(socket.localIP.lowercased()) {
            return false
        }

        return true
    }

    public static func extractIP(from endpoint: String) -> String {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed != "*" else { return "" }

        if trimmed.hasPrefix("["), let closeIdx = trimmed.firstIndex(of: "]") {
            var ip = String(trimmed[trimmed.index(after: trimmed.startIndex)..<closeIdx])
            if let zone = ip.firstIndex(of: "%") {
                ip = String(ip[..<zone])
            }
            return ip
        }

        if let colon = trimmed.lastIndex(of: ":") {
            let ip = String(trimmed[..<colon])
            if ip == "*" { return "" }
            return ip
        }
        return trimmed
    }

    public static func unescapeLsofCommand(_ raw: String) -> String {
        raw.replacingOccurrences(of: "\\x20", with: " ")
    }

    public static func isLoopbackAddress(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if lower == "::1" || lower == "localhost" {
            return true
        }
        if let octets = parseIPv4Octets(lower) {
            return octets.0 == 127
        }
        return false
    }

    public static func isClashFakeIP(_ ip: String) -> Bool {
        guard let octets = parseIPv4Octets(ip) else { return false }
        // 198.18.0.0/15 -> 198.18.x.x 和 198.19.x.x
        return octets.0 == 198 && (octets.1 == 18 || octets.1 == 19)
    }

    public static func isGuardianTUNAddress(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if GuardianRouteTable.guardianSelfTUNIPs.contains(lower) {
            return true
        }
        if let octets = parseIPv4Octets(lower) {
            // 198.20.0.0/16
            return octets.0 == 198 && octets.1 == 20
        }
        return false
    }

    private static func isUnspecifiedOrMulticast(_ ip: String) -> Bool {
        let lower = ip.lowercased()
        if lower == "0.0.0.0" || lower == "::" || lower.hasPrefix("ff") || lower.hasPrefix("fe80:") {
            return true
        }
        if let octets = parseIPv4Octets(lower) {
            if octets.0 == 0 || octets.0 >= 224 {
                return true
            }
        }
        return false
    }

    private static func parseIPv4Octets(_ ip: String) -> (UInt8, UInt8, UInt8, UInt8)? {
        let parts = ip.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4,
              let a = UInt8(parts[0]),
              let b = UInt8(parts[1]),
              let c = UInt8(parts[2]),
              let d = UInt8(parts[3]) else {
            return nil
        }
        return (a, b, c, d)
    }

    private static func isClashCommandName(_ command: String) -> Bool {
        let lower = command.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        for allowed in GuardianRouteTable.allowedClashProcessNames {
            let allowedLower = allowed.lowercased()
            if lower == allowedLower {
                return true
            }
            // lsof 默认截断 COMMAND 至 9 字符（如 FlClashCo、verge-mih）
            if lower.count >= 6 && allowedLower.hasPrefix(lower) {
                return true
            }
        }
        if lower == "mihomo" || lower == "routeguar" || lower == "routeguard" || lower == "routefenc" || lower == "routefence" {
            return true
        }
        return false
    }

    private static func isClashOrSystemPath(_ path: String) -> Bool {
        let normalized = AppPathMatcher.normalizePath(path)
        if AppPathMatcher.isProtectedSystemOrClashPath(normalized) {
            return true
        }
        for prefix in GuardianRouteTable.allowedClashPathPrefixes {
            if AppPathMatcher.matches(processPath: normalized, targetPath: prefix) {
                return true
            }
        }
        return false
    }

    private static func extractControllerHostPort(from clashAPIURL: String) -> String? {
        guard let endpoint = try? ClashEndpoint.parse(clashAPIURL) else { return nil }
        if case .http(let url) = endpoint, let host = url.host {
            let port = url.port ?? (url.scheme?.lowercased() == "https" ? 443 : 80)
            if host.contains(":") && !host.hasPrefix("[") {
                return "[\(host)]:\(port)"
            }
            return "\(host):\(port)"
        }
        return nil
    }

    private static func matchEnabledApp(
        command: String,
        processPath: String?,
        enabledApps: [ManagedApp]
    ) -> ManagedApp? {
        if let processPath, !processPath.isEmpty {
            var bestMatch: (app: ManagedApp, length: Int)?
            for app in enabledApps {
                for target in app.allMatchPaths {
                    if AppPathMatcher.matches(processPath: processPath, targetPath: target) {
                        let len = AppPathMatcher.normalizePath(target).count
                        if bestMatch == nil || len > bestMatch!.length {
                            bestMatch = (app, len)
                        }
                    }
                }
            }
            if let bestMatch {
                return bestMatch.app
            }
        }

        let trimmedCmd = command.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedCmd.isEmpty else { return nil }
        for app in enabledApps {
            for prefix in AppPathMatcher.processNamePrefixes(
                bundlePath: app.bundlePath,
                extraPaths: app.extraPaths,
                appName: app.name
            ) {
                if trimmedCmd == prefix || trimmedCmd.hasPrefix(prefix + " ") {
                    return app
                }
                // 处理 lsof 9 字符截断（例如 "Google Chrome" -> "Google Ch"，"antigravity-hans" -> "antigravi"）
                if trimmedCmd.count >= 9 && prefix.hasPrefix(trimmedCmd) {
                    return app
                }
            }
        }
        return nil
    }

    // MARK: - Default System Implementations (Memory Safe, No Escaping Raw Pointers)

    private static func defaultResolveProcessPath(pid: Int32) -> String? {
        guard pid > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
        let length = proc_pidpath(pid, &buffer, UInt32(buffer.count))
        guard length > 0 else { return nil }
        let safeCount = min(Int(length), buffer.count - 1)
        let utf8Bytes = buffer[..<safeCount].map { UInt8(bitPattern: $0) }
        let path = String(decoding: utf8Bytes, as: UTF8.self)
        return path.isEmpty ? nil : AppPathMatcher.normalizePath(path)
    }

    private static func defaultRunLsof() async throws -> String {
        try await withCheckedThrowingContinuation { continuation in
            let workQueue = DispatchQueue(label: "com.routeguard.bypass-inspector.lsof")
            let timeoutQueue = DispatchQueue(label: "com.routeguard.bypass-inspector.timeout")
            workQueue.async {
                let process = Process()
                process.executableURL = URL(fileURLWithPath: "/usr/sbin/lsof")
                process.arguments = ["-nP", "-iTCP", "-iUDP"]

                let stdoutPipe = Pipe()
                let stderrPipe = Pipe()
                process.standardOutput = stdoutPipe
                process.standardError = stderrPipe

                do {
                    try process.run()
                } catch {
                    continuation.resume(throwing: error)
                    return
                }

                let timeoutWork = DispatchWorkItem {
                    if process.isRunning {
                        process.terminate()
                    }
                }
                timeoutQueue.asyncAfter(deadline: .now() + 8.0, execute: timeoutWork)

                // 并行排空 stderr 避免管道阻塞，同时无任何共享可变引用跨并发边界
                let stderrQueue = DispatchQueue(label: "com.routeguard.bypass-inspector.stderr")
                let group = DispatchGroup()
                group.enter()
                stderrQueue.async {
                    _ = stderrPipe.fileHandleForReading.readDataToEndOfFile()
                    group.leave()
                }

                let stdoutData = stdoutPipe.fileHandleForReading.readDataToEndOfFile()
                group.wait()
                process.waitUntilExit()
                timeoutWork.cancel()

                continuation.resume(returning: String(decoding: stdoutData, as: UTF8.self))
            }
        }
    }
}
