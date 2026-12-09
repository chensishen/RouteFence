import Foundation
import os

public struct TrafficPollingContext: Sendable {
    public var apps: [ManagedApp]
    public var settings: AppSettings
    public var isForceBlocking: Bool

    public init(apps: [ManagedApp], settings: AppSettings, isForceBlocking: Bool = false) {
        self.apps = apps
        self.settings = settings
        self.isForceBlocking = isForceBlocking
    }
}

public struct TrafficSnapshotResult: Equatable, Sendable {
    public var liveConnections: [LiveConnection]
    public var emittedAlerts: [AlertRecord]
    public var perAppActiveCounts: [String: Int]
    public var offRouteAppIDs: Set<String>
    public var strategyGroupConnectionIDs: Set<String>

    public init(
        liveConnections: [LiveConnection] = [],
        emittedAlerts: [AlertRecord] = [],
        perAppActiveCounts: [String: Int] = [:],
        offRouteAppIDs: Set<String> = [],
        strategyGroupConnectionIDs: Set<String> = []
    ) {
        self.liveConnections = liveConnections
        self.emittedAlerts = emittedAlerts
        self.perAppActiveCounts = perAppActiveCounts
        self.offRouteAppIDs = offRouteAppIDs
        self.strategyGroupConnectionIDs = strategyGroupConnectionIDs
    }

    public var hasStrategyGroupHop: Bool {
        !strategyGroupConnectionIDs.isEmpty
    }
}

/// 1 秒级流量增量采集器与实时出站合规校验器（actor 隔离，Sendable）
public actor TrafficCollector {
    private struct CounterPair: Sendable {
        var upload: Int64
        var download: Int64
    }

    private struct AppDeltaAccumulator {
        var upBytes: Int64 = 0
        var downBytes: Int64 = 0
        var connCount: Int64 = 0
        var viaWGUp: Int64 = 0
        var viaWGDown: Int64 = 0
        var offRouteConn: Int64 = 0
    }

    private struct HostDeltaKey: Hashable {
        var appID: String
        var host: String
    }

    private let database: DatabaseManager
    public let postReloadSuppressionSeconds: TimeInterval

    private var previousCounters: [String: CounterPair] = [:]
    private var alertedOffRouteConnectionIDs: Set<String> = []
    private var isReloading: Bool = false
    private var reloadSuppressionUntil: Date?
    private var pollingTask: Task<Void, Never>?

    public init(
        database: DatabaseManager,
        postReloadSuppressionSeconds: TimeInterval = 2.5
    ) {
        self.database = database
        self.postReloadSuppressionSeconds = max(0, postReloadSuppressionSeconds)
    }

    deinit {
        pollingTask?.cancel()
    }

    // MARK: - Reload / Transition Suppression (Section 1.3 & R6)

    public func beginReloadSuppression(now: Date = Date()) {
        isReloading = true
        reloadSuppressionUntil = now.addingTimeInterval(postReloadSuppressionSeconds)
    }

    public func endReloadSuppression(now: Date = Date()) {
        isReloading = false
        reloadSuppressionUntil = now.addingTimeInterval(postReloadSuppressionSeconds)
    }

    public func isSuppressionActive(at now: Date = Date()) -> Bool {
        if isReloading {
            return true
        }
        if let until = reloadSuppressionUntil {
            return now < until
        }
        return false
    }

    // MARK: - State Inspection & Reset

    public var trackedConnectionIDs: Set<String> {
        Set(previousCounters.keys)
    }

    public func resetState() {
        previousCounters.removeAll()
        alertedOffRouteConnectionIDs.removeAll()
        isReloading = false
        reloadSuppressionUntil = nil
    }

    // MARK: - Polling Lifecycle (1s Cadence)

    public func startPolling(
        client: any ClashAPIControlling,
        intervalSeconds: TimeInterval = 1.0,
        contextProvider: @escaping @Sendable () async -> TrafficPollingContext,
        onSnapshot: (@Sendable (TrafficSnapshotResult) async -> Void)? = nil,
        onError: (@Sendable (Error) async -> Void)? = nil
    ) {
        pollingTask?.cancel()
        let clampedInterval = max(0.2, intervalSeconds)
        pollingTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                do {
                    let context = await contextProvider()
                    let result = try await self.pollOnce(
                        client: client,
                        apps: context.apps,
                        settings: context.settings,
                        isForceBlocking: context.isForceBlocking,
                        now: Date()
                    )
                    if let onSnapshot {
                        await onSnapshot(result)
                    }
                } catch is CancellationError {
                    return
                } catch {
                    if let onError {
                        await onError(error)
                    }
                }
                let nanos = UInt64(clampedInterval * 1_000_000_000)
                try? await Task.sleep(nanoseconds: nanos)
            }
        }
    }

    public func stopPolling() {
        pollingTask?.cancel()
        pollingTask = nil
    }

    public func pollOnce(
        client: any ClashAPIControlling,
        apps: [ManagedApp],
        settings: AppSettings,
        isForceBlocking: Bool = false,
        now: Date = Date()
    ) async throws -> TrafficSnapshotResult {
        let snapshot = try await client.getConnections()
        return try await processSnapshot(
            snapshot,
            apps: apps,
            settings: settings,
            isForceBlocking: isForceBlocking,
            now: now
        )
    }

    // MARK: - Deterministic Snapshot Processing

    public func processSnapshot(
        _ snapshot: ClashConnectionsSnapshot,
        apps: [ManagedApp],
        settings: AppSettings,
        isForceBlocking: Bool = false,
        now: Date = Date()
    ) async throws -> TrafficSnapshotResult {
        let connections = snapshot.connections ?? []
        let suppressed = isSuppressionActive(at: now)
        let hourTS = DatabaseManager.hourTimestamp(for: now)
        let day = DatabaseManager.dayString(for: now)

        var nextCounters: [String: CounterPair] = [:]
        nextCounters.reserveCapacity(connections.count)

        var liveConnections: [LiveConnection] = []
        liveConnections.reserveCapacity(connections.count)

        var emittedAlerts: [AlertRecord] = []
        var perAppActiveCounts: [String: Int] = [:]
        var offRouteAppIDs: Set<String> = []
        var strategyGroupConnectionIDs: Set<String> = []

        var appDeltas: [String: AppDeltaAccumulator] = [:]
        var hostDeltas: [HostDeltaKey: (up: Int64, down: Int64)] = [:]

        let configuredWG = settings.wgOutboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        let enforceBlocking = settings.masterEnabled && (settings.blockAllManaged || isForceBlocking)
        let enforceWireGuard = settings.masterEnabled && !enforceBlocking && !configuredWG.isEmpty

        for conn in connections {
            let currentUp = max(0, conn.upload)
            let currentDown = max(0, conn.download)

            let upDelta: Int64
            let downDelta: Int64
            let isNewConnection: Bool
            if let prev = previousCounters[conn.id] {
                upDelta = max(0, currentUp - prev.upload)
                downDelta = max(0, currentDown - prev.download)
                isNewConnection = false
            } else {
                upDelta = currentUp
                downDelta = currentDown
                isNewConnection = true
            }
            nextCounters[conn.id] = CounterPair(upload: currentUp, download: currentDown)

            let processPath = conn.metadata.processPath ?? ""
            let processName = conn.metadata.process ?? ""
            let matchedApp = Self.matchApp(processPath: processPath, processName: processName, apps: apps)

            let terminalOutbound = conn.terminalOutbound
            let passedStrategyGroup = conn.chains.count > 1
            if passedStrategyGroup {
                strategyGroupConnectionIDs.insert(conn.id)
            }

            let rawHost = (conn.metadata.host?.isEmpty == false)
                ? (conn.metadata.host ?? "")
                : (conn.metadata.destinationIP ?? "")
            let sanitizedHost = DatabaseManager.sanitizeHostForStorage(rawHost)

            var isOffRoute = false
            if let app = matchedApp {
                perAppActiveCounts[app.id, default: 0] += 1

                let viaWG = !configuredWG.isEmpty && terminalOutbound == configuredWG

                // 仅对已加入围栏（enabled == true）的应用做出站合规判定与 off_route 告警（6.3 & A.4 #7）
                if app.enabled {
                    if enforceBlocking {
                        let upper = terminalOutbound.uppercased()
                        if upper != "REJECT" && upper != "REJECT-DROP" {
                            isOffRoute = true
                        }
                    } else if enforceWireGuard {
                        if terminalOutbound != configuredWG {
                            isOffRoute = true
                        }
                    }
                }

                var acc = appDeltas[app.id] ?? AppDeltaAccumulator()
                acc.upBytes += upDelta
                acc.downBytes += downDelta
                if isNewConnection {
                    acc.connCount += 1
                }
                if viaWG {
                    acc.viaWGUp += upDelta
                    acc.viaWGDown += downDelta
                }

                if isOffRoute {
                    if !suppressed {
                        offRouteAppIDs.insert(app.id)
                        if !alertedOffRouteConnectionIDs.contains(conn.id) {
                            alertedOffRouteConnectionIDs.insert(conn.id)
                            acc.offRouteConn += 1
                            let expectedLabel = enforceBlocking ? "REJECT" : configuredWG
                            let hopInfo = passedStrategyGroup ? "（经策略组跳转：\(conn.chains.joined(separator: " <- "))）" : ""
                            let targetLabel = sanitizedHost.isEmpty ? (conn.metadata.destinationIP ?? "unknown") : sanitizedHost
                            let detail = "\(app.name) 连接 \(targetLabel) 实际出站为 \(terminalOutbound.isEmpty ? "<空>" : terminalOutbound)，预期 \(expectedLabel)\(hopInfo)"
                            let alert = AlertRecord(
                                timestamp: now,
                                appID: app.id,
                                type: .offRoute,
                                detail: detail
                            )
                            let persisted = try await database.insertAlert(alert)
                            emittedAlerts.append(persisted)
                        }
                    }
                }

                appDeltas[app.id] = acc

                if !sanitizedHost.isEmpty && (upDelta > 0 || downDelta > 0) {
                    let key = HostDeltaKey(appID: app.id, host: sanitizedHost)
                    var pair = hostDeltas[key] ?? (0, 0)
                    pair.up += upDelta
                    pair.down += downDelta
                    hostDeltas[key] = pair
                }
            }

            liveConnections.append(LiveConnection(
                id: conn.id,
                appID: matchedApp?.id,
                host: sanitizedHost,
                destinationIP: conn.metadata.destinationIP ?? "",
                destinationPort: conn.metadata.destinationPort ?? "",
                network: conn.metadata.network ?? "",
                processPath: processPath,
                processName: processName,
                chains: conn.chains,
                terminalOutbound: terminalOutbound,
                uploadBytes: currentUp,
                downloadBytes: currentDown,
                rule: conn.rule ?? "",
                isOffRoute: isOffRoute && !suppressed,
                start: Self.parseStartDate(conn.start)
            ))
        }

        // 清理已关闭连接 ID（防内存泄漏，并保证新连接重新计增量）
        let activeIDs = Set(nextCounters.keys)
        previousCounters = nextCounters
        alertedOffRouteConnectionIDs = alertedOffRouteConnectionIDs.intersection(activeIDs)

        for (appID, acc) in appDeltas {
            try await database.recordTrafficDelta(
                appID: appID,
                hourTimestamp: hourTS,
                upDelta: acc.upBytes,
                downDelta: acc.downBytes,
                connDelta: acc.connCount,
                viaWGUp: acc.viaWGUp,
                viaWGDown: acc.viaWGDown,
                offRouteDelta: acc.offRouteConn
            )
        }

        for (key, delta) in hostDeltas {
            try await database.recordHostDelta(
                appID: key.appID,
                day: day,
                host: key.host,
                upDelta: delta.up,
                downDelta: delta.down
            )
        }

        return TrafficSnapshotResult(
            liveConnections: liveConnections,
            emittedAlerts: emittedAlerts,
            perAppActiveCounts: perAppActiveCounts,
            offRouteAppIDs: offRouteAppIDs,
            strategyGroupConnectionIDs: strategyGroupConnectionIDs
        )
    }

    // MARK: - App Matching & Date Parsing

    public static func matchApp(
        processPath: String,
        processName: String,
        apps: [ManagedApp]
    ) -> ManagedApp? {
        let normalizedProcPath = AppPathMatcher.normalizePath(processPath)
        if !normalizedProcPath.isEmpty {
            var bestMatch: (app: ManagedApp, matchedLength: Int)?
            for app in apps {
                for target in app.allMatchPaths {
                    if AppPathMatcher.matches(processPath: normalizedProcPath, targetPath: target) {
                        let len = AppPathMatcher.normalizePath(target).count
                        if bestMatch == nil || len > bestMatch!.matchedLength {
                            bestMatch = (app, len)
                        }
                    }
                }
            }
            if let bestMatch {
                return bestMatch.app
            }
        }

        let trimmedName = processName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedName.isEmpty else { return nil }
        for app in apps {
            for prefix in AppPathMatcher.processNamePrefixes(
                bundlePath: app.bundlePath,
                extraPaths: app.extraPaths,
                appName: app.name
            ) {
                if trimmedName == prefix || trimmedName.hasPrefix(prefix + " ") {
                    return app
                }
            }
        }
        return nil
    }

    private struct DateFormatterBox: @unchecked Sendable {
        let withFractional: ISO8601DateFormatter
        let plain: ISO8601DateFormatter

        init() {
            let f1 = ISO8601DateFormatter()
            f1.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            self.withFractional = f1

            let f2 = ISO8601DateFormatter()
            f2.formatOptions = [.withInternetDateTime]
            self.plain = f2
        }
    }

    private static let dateFormattersLock = OSAllocatedUnfairLock(initialState: DateFormatterBox())

    private static func parseStartDate(_ raw: String?) -> Date? {
        guard let raw, !raw.isEmpty else { return nil }
        return dateFormattersLock.withLock { box in
            if let date = box.withFractional.date(from: raw) {
                return date
            }
            return box.plain.date(from: raw)
        }
    }
}
