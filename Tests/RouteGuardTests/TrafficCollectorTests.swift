import Foundation
import Testing
@testable import RouteGuardCore

@Suite("TrafficCollector Tests")
struct TrafficCollectorTests {
    private func makeChromeApp(enabled: Bool = true) -> ManagedApp {
        ManagedApp(
            id: "app-chrome",
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app",
            enabled: enabled
        )
    }

    private func makeTelegramApp(enabled: Bool = false) -> ManagedApp {
        ManagedApp(
            id: "app-telegram",
            name: "Telegram",
            bundleID: "ru.keepcoder.Telegram",
            bundlePath: "/Applications/Telegram.app",
            enabled: enabled
        )
    }

    private func makeSettings(
        wgOutbound: String = "US-Oregon-WG",
        masterEnabled: Bool = true,
        blockAllManaged: Bool = false
    ) -> AppSettings {
        AppSettings(
            wgOutboundName: wgOutbound,
            masterEnabled: masterEnabled,
            blockAllManaged: blockAllManaged
        )
    }

    @Test("Computes non-negative deltas across sequential snapshots and prunes closed connections")
    func sequentialDeltasAndClosedPruning() async throws {
        let db = try DatabaseManager.inMemory()
        let collector = TrafficCollector(database: db)
        let chrome = makeChromeApp(enabled: true)
        let settings = makeSettings()
        let now = Date(timeIntervalSince1970: 1_765_020_000)

        // Snapshot 1: two active connections
        let snap1 = ClashConnectionsSnapshot(connections: [
            ClashConnection(
                id: "c1",
                metadata: ClashConnectionMetadata(
                    network: "tcp",
                    destinationIP: "93.184.216.34",
                    destinationPort: "443",
                    host: "https://example.com/secret/path?token=xyz",
                    process: "Google Chrome Helper",
                    processPath: "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
                ),
                upload: 100,
                download: 500,
                chains: ["US-Oregon-WG"]
            ),
            ClashConnection(
                id: "c2",
                metadata: ClashConnectionMetadata(
                    network: "udp",
                    destinationIP: "1.1.1.1",
                    destinationPort: "443",
                    host: "cloudflare.com",
                    process: "Google Chrome",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 40,
                download: 60,
                chains: ["US-Oregon-WG"]
            )
        ])

        let res1 = try await collector.processSnapshot(snap1, apps: [chrome], settings: settings, now: now)
        #expect(res1.liveConnections.count == 2)
        #expect(res1.emittedAlerts.isEmpty)
        #expect(res1.perAppActiveCounts[chrome.id] == 2)
        #expect(await collector.trackedConnectionIDs == ["c1", "c2"])

        // Snapshot 2: c1 grew, c2 closed, c3 opened (matched by process name fallback)
        let snap2 = ClashConnectionsSnapshot(connections: [
            ClashConnection(
                id: "c1",
                metadata: ClashConnectionMetadata(
                    network: "tcp",
                    destinationIP: "93.184.216.34",
                    destinationPort: "443",
                    host: "example.com",
                    process: "Google Chrome Helper",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 250,   // +150
                download: 800, // +300
                chains: ["US-Oregon-WG"]
            ),
            ClashConnection(
                id: "c3",
                metadata: ClashConnectionMetadata(
                    network: "tcp",
                    destinationIP: "8.8.8.8",
                    destinationPort: "443",
                    host: "dns.google",
                    process: "Google Chrome Helper",
                    processPath: "" // fallback to process name prefix
                ),
                upload: 20,
                download: 30,
                chains: ["US-Oregon-WG"]
            )
        ])

        let res2 = try await collector.processSnapshot(snap2, apps: [chrome], settings: settings, now: now.addingTimeInterval(1))
        #expect(res2.emittedAlerts.isEmpty)
        #expect(await collector.trackedConnectionIDs == ["c1", "c3"]) // c2 pruned!

        // Verify persisted SQLite deltas: up = 100 + 40 + 150 + 20 = 310, down = 500 + 60 + 300 + 30 = 890, conn = 3
        let summary = try await db.trafficSummary(appID: chrome.id, range: .today, now: now)
        #expect(summary.upBytes == 310)
        #expect(summary.downBytes == 890)
        #expect(summary.connCount == 3)
        #expect(summary.viaWGUp == 310)
        #expect(summary.viaWGDown == 890)
        #expect(summary.offRouteConn == 0)

        // Verify privacy sanitization in host_stats (no URL path/query stored)
        let hosts = try await db.topHosts(appID: chrome.id, range: .today, limit: 10, now: now)
        #expect(hosts.first?.host == "example.com")
        #expect(hosts.first?.upBytes == 250)
        #expect(hosts.first?.downBytes == 800)
    }

    @Test("Evaluates terminal outbound via chains.first and detects strategy group hops")
    func terminalOutboundAndStrategyGroupCheck() async throws {
        let db = try DatabaseManager.inMemory()
        let collector = TrafficCollector(database: db)
        let chrome = makeChromeApp(enabled: true)
        let settings = makeSettings(wgOutbound: "US-Oregon-WG")
        let now = Date(timeIntervalSince1970: 1_765_020_000)

        let snap = ClashConnectionsSnapshot(connections: [
            // chains.first is US-Oregon-WG, routed via strategy group "Auto"
            ClashConnection(
                id: "via-group-wg",
                metadata: ClashConnectionMetadata(
                    host: "ok.example.com",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 100,
                download: 200,
                chains: ["US-Oregon-WG", "Auto"]
            ),
            // chains.first is DIRECT even though group name appears later -> OFF ROUTE!
            ClashConnection(
                id: "via-group-direct",
                metadata: ClashConnectionMetadata(
                    host: "leak.example.com",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 50,
                download: 60,
                chains: ["DIRECT", "ProxyGroup"]
            )
        ])

        let result = try await collector.processSnapshot(snap, apps: [chrome], settings: settings, now: now)
        #expect(result.hasStrategyGroupHop == true)
        #expect(result.strategyGroupConnectionIDs == ["via-group-wg", "via-group-direct"])
        #expect(result.offRouteAppIDs == [chrome.id])
        #expect(result.emittedAlerts.count == 1)
        #expect(result.emittedAlerts[0].type == .offRoute)
        #expect(result.emittedAlerts[0].appID == chrome.id)

        let liveByID = Dictionary(uniqueKeysWithValues: result.liveConnections.map { ($0.id, $0) })
        #expect(liveByID["via-group-wg"]?.isOffRoute == false)
        #expect(liveByID["via-group-wg"]?.terminalOutbound == "US-Oregon-WG")
        #expect(liveByID["via-group-direct"]?.isOffRoute == true)
        #expect(liveByID["via-group-direct"]?.terminalOutbound == "DIRECT")
    }

    @Test("Disabled app records traffic stats without off_route count or alert (A.4 #7)")
    func disabledAppLogsTrafficWithoutOffRouteAlert() async throws {
        let db = try DatabaseManager.inMemory()
        let collector = TrafficCollector(database: db)
        let enabledApp = makeChromeApp(enabled: true)
        let disabledApp = makeTelegramApp(enabled: false)
        let settings = makeSettings(wgOutbound: "US-Oregon-WG")
        let now = Date(timeIntervalSince1970: 1_765_020_000)

        let snap = ClashConnectionsSnapshot(connections: [
            ClashConnection(
                id: "tg-direct",
                metadata: ClashConnectionMetadata(
                    host: "api.telegram.org",
                    processPath: "/Applications/Telegram.app/Contents/MacOS/Telegram"
                ),
                upload: 500,
                download: 1500,
                chains: ["DIRECT"]
            ),
            ClashConnection(
                id: "chrome-direct",
                metadata: ClashConnectionMetadata(
                    host: "ipify.org",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 100,
                download: 200,
                chains: ["DIRECT"]
            )
        ])

        let result = try await collector.processSnapshot(
            snap,
            apps: [enabledApp, disabledApp],
            settings: settings,
            now: now
        )

        // Only enabledApp triggers off_route alert
        #expect(result.emittedAlerts.count == 1)
        #expect(result.emittedAlerts[0].appID == enabledApp.id)
        #expect(result.offRouteAppIDs == [enabledApp.id])

        // Disabled app STILL has its traffic persisted, with offRouteConn == 0
        let tgSummary = try await db.trafficSummary(appID: disabledApp.id, range: .today, now: now)
        #expect(tgSummary.upBytes == 500)
        #expect(tgSummary.downBytes == 1500)
        #expect(tgSummary.connCount == 1)
        #expect(tgSummary.offRouteConn == 0)

        // Enabled app has offRouteConn == 1
        let chromeSummary = try await db.trafficSummary(appID: enabledApp.id, range: .today, now: now)
        #expect(chromeSummary.offRouteConn == 1)
    }

    @Test("blockAllManaged / isForceBlocking requires REJECT terminal outbound")
    func blockAllManagedRejectCompliance() async throws {
        let db = try DatabaseManager.inMemory()
        let collector = TrafficCollector(database: db)
        let chrome = makeChromeApp(enabled: true)
        let settings = makeSettings(wgOutbound: "US-Oregon-WG", masterEnabled: true, blockAllManaged: true)
        let now = Date(timeIntervalSince1970: 1_765_020_000)

        let snap = ClashConnectionsSnapshot(connections: [
            ClashConnection(
                id: "blocked-ok",
                metadata: ClashConnectionMetadata(
                    host: "blocked.example.com",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 0,
                download: 0,
                chains: ["REJECT"]
            ),
            ClashConnection(
                id: "escaped-wg",
                metadata: ClashConnectionMetadata(
                    host: "escaped.example.com",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 80,
                download: 120,
                chains: ["US-Oregon-WG"]
            )
        ])

        let result = try await collector.processSnapshot(snap, apps: [chrome], settings: settings, now: now)
        let liveByID = Dictionary(uniqueKeysWithValues: result.liveConnections.map { ($0.id, $0) })
        #expect(liveByID["blocked-ok"]?.isOffRoute == false)
        #expect(liveByID["escaped-wg"]?.isOffRoute == true)
        #expect(result.emittedAlerts.count == 1)
        #expect(result.emittedAlerts[0].type == .offRoute)
        #expect(result.emittedAlerts[0].detail.contains("REJECT"))
    }

    @Test("2.5s post-reload suppression window silences transient off_route alerts then resumes")
    func postReloadSuppressionWindow() async throws {
        let db = try DatabaseManager.inMemory()
        let collector = TrafficCollector(database: db)
        let chrome = makeChromeApp(enabled: true)
        let settings = makeSettings(wgOutbound: "US-Oregon-WG")
        let t0 = Date(timeIntervalSince1970: 1_765_030_000)

        let leakingSnapshot = ClashConnectionsSnapshot(connections: [
            ClashConnection(
                id: "transient-1",
                metadata: ClashConnectionMetadata(
                    host: "transient.example.com",
                    processPath: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                ),
                upload: 100,
                download: 200,
                chains: ["DIRECT"]
            )
        ])

        // During reload: suppressed
        await collector.beginReloadSuppression(now: t0)
        #expect(await collector.isSuppressionActive(at: t0.addingTimeInterval(5.0)) == true)
        let duringReload = try await collector.processSnapshot(
            leakingSnapshot,
            apps: [chrome],
            settings: settings,
            now: t0.addingTimeInterval(1.0)
        )
        #expect(duringReload.emittedAlerts.isEmpty)
        #expect(duringReload.offRouteAppIDs.isEmpty)

        // Reload ends at t1 = t0 + 2.0s; 2.5s cooldown lasts until t1 + 2.5s = t0 + 4.5s
        let t1 = t0.addingTimeInterval(2.0)
        await collector.endReloadSuppression(now: t1)

        // At t1 + 1.0s and t1 + 2.4s: still suppressed
        let after1s = try await collector.processSnapshot(
            leakingSnapshot,
            apps: [chrome],
            settings: settings,
            now: t1.addingTimeInterval(1.0)
        )
        #expect(after1s.emittedAlerts.isEmpty)

        let after2_4s = try await collector.processSnapshot(
            leakingSnapshot,
            apps: [chrome],
            settings: settings,
            now: t1.addingTimeInterval(2.4)
        )
        #expect(after2_4s.emittedAlerts.isEmpty)

        // At t1 + 2.5s: suppression expired, persistent off-route connection now alerts once!
        let after2_5s = try await collector.processSnapshot(
            leakingSnapshot,
            apps: [chrome],
            settings: settings,
            now: t1.addingTimeInterval(2.5)
        )
        #expect(after2_5s.emittedAlerts.count == 1)
        #expect(after2_5s.emittedAlerts[0].type == .offRoute)
        #expect(after2_5s.offRouteAppIDs == [chrome.id])

        // Subsequent poll for the same connection ID does not duplicate alert
        let after3_5s = try await collector.processSnapshot(
            leakingSnapshot,
            apps: [chrome],
            settings: settings,
            now: t1.addingTimeInterval(3.5)
        )
        #expect(after3_5s.emittedAlerts.isEmpty)
    }
}
