import Foundation
import Testing
@testable import RouteGuardCore

@Suite("DatabaseManager Tests")
struct DatabaseManagerTests {
    @Test("CRUD for ManagedApp including UNIQUE bundle_path enforcement")
    func managedAppCRUDAndUniqueBundlePath() async throws {
        let db = try DatabaseManager.inMemory()
        let t0 = Date(timeIntervalSince1970: 1_765_000_000)

        let chrome = ManagedApp(
            id: "app-chrome",
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app/",
            extraPaths: ["/opt/homebrew/bin/chromedriver"],
            enabled: true,
            blockNetwork: true,
            createdAt: t0
        )
        try await db.upsertApp(chrome)

        var apps = try await db.fetchApps()
        #expect(apps.count == 1)
        #expect(apps[0].id == "app-chrome")
        #expect(apps[0].bundlePath == "/Applications/Google Chrome.app")
        #expect(apps[0].extraPaths == ["/opt/homebrew/bin/chromedriver"])
        #expect(apps[0].enabled == true)

        // Updating same id succeeds
        try await db.setAppEnabled(id: "app-chrome", enabled: false)
        try await db.updateExtraPaths(id: "app-chrome", extraPaths: ["/opt/homebrew/bin/node", "/opt/homebrew/bin/node"])
        let updated = try await db.fetchApp(id: "app-chrome")
        #expect(updated?.enabled == false)
        #expect(updated?.extraPaths == ["/opt/homebrew/bin/node"])

        // Inserting different id with duplicate bundle_path must fail (UNIQUE constraint)
        let duplicatePathApp = ManagedApp(
            id: "app-chrome-dup",
            name: "Chrome Copy",
            bundleID: "com.google.Chrome.copy",
            bundlePath: "/Applications/Google Chrome.app",
            createdAt: t0.addingTimeInterval(10)
        )
        await #expect(throws: DatabaseError.self) {
            try await db.upsertApp(duplicatePathApp)
        }

        // Delete app
        try await db.deleteApp(id: "app-chrome")
        apps = try await db.fetchApps()
        #expect(apps.isEmpty)
    }

    @Test("Rejects protected system and Clash paths on upsert and updateExtraPaths")
    func protectedPathsRejected() async throws {
        let db = try DatabaseManager.inMemory()

        let protectedCandidates = [
            "/System/Library/CoreServices/Finder.app",
            "/usr/bin/curl",
            "/Applications/FlClash.app",
            "/Applications/Clash Verge.app",
            "/Applications/Clash Verge Rev.app",
            "/Applications/RouteGuard.app",
            "/Applications/RouteFence.app"
        ]

        for (index, path) in protectedCandidates.enumerated() {
            let app = ManagedApp(
                id: "bad-\(index)",
                name: "Bad App",
                bundleID: "com.bad.\(index)",
                bundlePath: path
            )
            await #expect(throws: DatabaseError.self) {
                try await db.upsertApp(app)
            }
        }

        // Valid app with protected extra path rejected
        let appWithBadExtra = ManagedApp(
            id: "app-telegram",
            name: "Telegram",
            bundleID: "ru.keepcoder.Telegram",
            bundlePath: "/Applications/Telegram.app",
            extraPaths: ["/Applications/FlClash.app/Contents/MacOS/FlClash"]
        )
        await #expect(throws: DatabaseError.self) {
            try await db.upsertApp(appWithBadExtra)
        }

        // Valid app succeeds, then updateExtraPaths rejects protected path
        let validApp = ManagedApp(
            id: "app-telegram",
            name: "Telegram",
            bundleID: "ru.keepcoder.Telegram",
            bundlePath: "/Applications/Telegram.app"
        )
        try await db.upsertApp(validApp)
        await #expect(throws: DatabaseError.self) {
            try await db.updateExtraPaths(id: "app-telegram", extraPaths: ["/System/Library/Frameworks"])
        }
    }

    @Test("AppSettings round-trip, legacy quit/freeze migration, and zero clashSecret in SQLite")
    func settingsRoundTripAndMigration() async throws {
        let db = try DatabaseManager.inMemory()

        // Default settings when table is empty
        let defaults = try await db.loadSettings()
        #expect(defaults == AppSettings())

        // Round-trip save & load
        var custom = AppSettings(
            accessMode: .vergeController,
            clashAPIURL: "unix:///var/run/clash-verge-service/users/501/verge-mihomo.sock",
            ruleProviderName: "managed-apps",
            ruleProviderPath: "/tmp/managed-apps.yaml",
            blockRuleProviderName: "managed-apps-block",
            blockRuleProviderPath: "/tmp/managed-apps-block.yaml",
            wgOutboundName: "US-Oregon-WG",
            expectedEgressIP: "203.0.113.42",
            onCoreDown: .disconnectOnly,
            allowLAN: true,
            masterEnabled: true,
            blockAllManaged: true,
            launchAtLogin: true,
            onboardingCompleted: true
        )
        try await db.saveSettings(custom)
        let loaded = try await db.loadSettings()
        #expect(loaded == custom)
        #expect(loaded.lineEnabled == false)

        let storedRaw = try await db.rawSettingValue(forKey: DatabaseManager.appSettingsKey) ?? ""
        #expect(!storedRaw.contains("clashSecret"))
        #expect(!storedRaw.contains("clash_secret"))

        // Simulate legacy SQLite JSON containing "quit" and "clashSecret"
        let legacyQuitJSON = """
        {
            "accessMode": "flclash_controller",
            "clashAPIURL": "http://127.0.0.1:9090",
            "clashSecret": "super-secret-do-not-store",
            "ruleProviderName": "managed-apps",
            "ruleProviderPath": "",
            "blockRuleProviderName": "managed-apps-block",
            "blockRuleProviderPath": "",
            "wgOutboundName": "US-WG",
            "expectedEgressIP": "",
            "onCoreDown": "quit",
            "allowLAN": false,
            "masterEnabled": true,
            "blockAllManaged": false,
            "launchAtLogin": false,
            "onboardingCompleted": true
        }
        """
        try await db.setRawSettingValue(legacyQuitJSON, forKey: DatabaseManager.appSettingsKey)
        let migratedQuit = try await db.loadSettings()
        #expect(migratedQuit.onCoreDown == .blockNetwork)
        #expect(migratedQuit.wgOutboundName == "US-WG")

        // Verify SQLite was rewritten cleanly without "quit" or "clashSecret"
        let rewrittenAfterQuit = try await db.rawSettingValue(forKey: DatabaseManager.appSettingsKey) ?? ""
        #expect(rewrittenAfterQuit.contains("\"block_network\""))
        #expect(!rewrittenAfterQuit.contains("\"quit\""))
        #expect(!rewrittenAfterQuit.contains("super-secret-do-not-store"))
        #expect(!rewrittenAfterQuit.contains("clashSecret"))

        // Simulate legacy SQLite JSON containing "freeze"
        let legacyFreezeJSON = legacyQuitJSON.replacingOccurrences(of: "\"quit\"", with: "\"freeze\"")
        try await db.setRawSettingValue(legacyFreezeJSON, forKey: DatabaseManager.appSettingsKey)
        let migratedFreeze = try await db.loadSettings()
        #expect(migratedFreeze.onCoreDown == .blockNetwork)
        let rewrittenAfterFreeze = try await db.rawSettingValue(forKey: DatabaseManager.appSettingsKey) ?? ""
        #expect(!rewrittenAfterFreeze.contains("\"freeze\""))

        // Ensure saving updated settings still never writes clashSecret
        custom.onCoreDown = .blockNetwork
        try await db.saveSettings(custom)
        let finalRaw = try await db.rawSettingValue(forKey: DatabaseManager.appSettingsKey) ?? ""
        #expect(!finalRaw.contains("clashSecret"))
    }

    @Test("Traffic deltas, summaries, hourly/daily queries, Top-N hosts, and clearTrafficStats")
    func trafficBucketsHostStatsAndClear() async throws {
        let db = try DatabaseManager.inMemory()
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current
        let now = calendar.date(from: DateComponents(year: 2026, month: 12, day: 6, hour: 15, minute: 30))!
        let hour1 = DatabaseManager.hourTimestamp(for: now.addingTimeInterval(-3600))
        let hour2 = DatabaseManager.hourTimestamp(for: now)
        let today = DatabaseManager.dayString(for: now)

        // Increment same hour twice
        try await db.recordTrafficDelta(
            appID: "app-1",
            hourTimestamp: hour1,
            upDelta: 100,
            downDelta: 200,
            connDelta: 2,
            viaWGUp: 100,
            viaWGDown: 200,
            offRouteDelta: 0
        )
        try await db.recordTrafficDelta(
            appID: "app-1",
            hourTimestamp: hour1,
            upDelta: 50,
            downDelta: 150,
            connDelta: 1,
            viaWGUp: 0,
            viaWGDown: 0,
            offRouteDelta: 1
        )
        try await db.recordTrafficDelta(
            appID: "app-1",
            hourTimestamp: hour2,
            upDelta: 300,
            downDelta: 400,
            connDelta: 3,
            viaWGUp: 300,
            viaWGDown: 400,
            offRouteDelta: 0
        )
        try await db.recordTrafficDelta(
            appID: "app-2",
            hourTimestamp: hour2,
            upDelta: 10,
            downDelta: 20,
            connDelta: 1,
            viaWGUp: 10,
            viaWGDown: 20,
            offRouteDelta: 0
        )

        let summaryApp1 = try await db.trafficSummary(appID: "app-1", range: .today, now: now)
        #expect(summaryApp1.upBytes == 450)
        #expect(summaryApp1.downBytes == 750)
        #expect(summaryApp1.connCount == 6)
        #expect(summaryApp1.viaWGUp == 400)
        #expect(summaryApp1.viaWGDown == 600)
        #expect(summaryApp1.offRouteConn == 1)

        let summaryAll = try await db.trafficSummary(appID: nil, range: .today, now: now)
        #expect(summaryAll.upBytes == 460)
        #expect(summaryAll.downBytes == 770)
        #expect(summaryAll.connCount == 7)

        let hourlyApp1 = try await db.hourlyBuckets(
            appID: "app-1",
            since: now.addingTimeInterval(-7200),
            until: now
        )
        #expect(hourlyApp1.count == 2)
        #expect(hourlyApp1[0].upBytes == 150)
        #expect(hourlyApp1[0].downBytes == 350)
        #expect(hourlyApp1[1].upBytes == 300)

        let dailyApp1 = try await db.dailyBuckets(appID: "app-1", range: .last7Days, now: now)
        #expect(dailyApp1.count == 1)
        #expect(dailyApp1[0].day == today)
        #expect(dailyApp1[0].totalBytes == 1200)

        // Host stats Top-N with privacy URL stripping
        try await db.recordHostDelta(appID: "app-1", day: today, host: "https://api.example.com/v1/private?token=123", upDelta: 100, downDelta: 900)
        try await db.recordHostDelta(appID: "app-1", day: today, host: "api.example.com:443", upDelta: 50, downDelta: 50)
        try await db.recordHostDelta(appID: "app-1", day: today, host: "cdn.example.net/assets/a.js", upDelta: 10, downDelta: 500)
        try await db.recordHostDelta(appID: "app-1", day: today, host: "small.example.org", upDelta: 10, downDelta: 20)

        let top2 = try await db.topHosts(appID: "app-1", range: .today, limit: 2, now: now)
        #expect(top2.count == 2)
        #expect(top2[0].host == "api.example.com")
        #expect(top2[0].upBytes == 150)
        #expect(top2[0].downBytes == 950)
        #expect(top2[1].host == "cdn.example.net")
        #expect(top2[1].totalBytes == 510)

        // Clear traffic stats preserves managed apps
        try await db.upsertApp(ManagedApp(id: "app-1", name: "App1", bundleID: "com.test.app1", bundlePath: "/Applications/App1.app"))
        try await db.clearTrafficStats()

        let clearedSummary = try await db.trafficSummary(appID: nil, range: .last30Days, now: now)
        #expect(clearedSummary.totalBytes == 0)
        #expect(try await db.topHosts(appID: "app-1", range: .today, limit: 10, now: now).isEmpty)
        #expect(try await db.fetchApps().count == 1)
    }

    @Test("90-day hourly-to-daily compaction aggregates old rows and preserves recent rows in one transaction")
    func ninetyDayCompaction() async throws {
        let db = try DatabaseManager.inMemory()
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = .current

        let now = calendar.date(from: DateComponents(year: 2026, month: 12, day: 6, hour: 12, minute: 0))!
        let oldDay1Morning = calendar.date(from: DateComponents(year: 2026, month: 8, day: 1, hour: 9, minute: 0))!
        let oldDay1Evening = calendar.date(from: DateComponents(year: 2026, month: 8, day: 1, hour: 18, minute: 0))!
        let oldDay2 = calendar.date(from: DateComponents(year: 2026, month: 8, day: 2, hour: 10, minute: 0))!
        let recentDay = calendar.date(from: DateComponents(year: 2026, month: 12, day: 5, hour: 14, minute: 0))!

        // Two hourly buckets on the same >90d day
        try await db.recordTrafficDelta(
            appID: "app-a",
            hourTimestamp: DatabaseManager.hourTimestamp(for: oldDay1Morning),
            upDelta: 1000, downDelta: 2000, connDelta: 5,
            viaWGUp: 900, viaWGDown: 1800, offRouteDelta: 1
        )
        try await db.recordTrafficDelta(
            appID: "app-a",
            hourTimestamp: DatabaseManager.hourTimestamp(for: oldDay1Evening),
            upDelta: 500, downDelta: 1500, connDelta: 3,
            viaWGUp: 500, viaWGDown: 1500, offRouteDelta: 0
        )
        // Another >90d day
        try await db.recordTrafficDelta(
            appID: "app-a",
            hourTimestamp: DatabaseManager.hourTimestamp(for: oldDay2),
            upDelta: 300, downDelta: 700, connDelta: 2,
            viaWGUp: 300, viaWGDown: 700, offRouteDelta: 0
        )
        // Recent bucket (<90d) should NOT be compacted
        try await db.recordTrafficDelta(
            appID: "app-a",
            hourTimestamp: DatabaseManager.hourTimestamp(for: recentDay),
            upDelta: 42, downDelta: 58, connDelta: 1,
            viaWGUp: 42, viaWGDown: 58, offRouteDelta: 0
        )

        let deletedCount = try await db.compactHourlyBuckets(olderThanDays: 90, now: now)
        #expect(deletedCount == 3)

        // Only the recent hourly bucket remains
        let remainingHourly = try await db.hourlyBuckets(
            appID: "app-a",
            since: Date(timeIntervalSince1970: 0),
            until: now.addingTimeInterval(3600)
        )
        #expect(remainingHourly.count == 1)
        #expect(remainingHourly[0].hourTimestamp == DatabaseManager.hourTimestamp(for: recentDay))
        #expect(remainingHourly[0].totalBytes == 100)

        // Compacted daily buckets contain aggregated sums
        let compacted = try await db.compactedDailyBuckets(appID: "app-a")
        #expect(compacted.count == 2)
        #expect(compacted[0].day == "2026-08-01")
        #expect(compacted[0].upBytes == 1500)
        #expect(compacted[0].downBytes == 3500)
        #expect(compacted[0].connCount == 8)
        #expect(compacted[0].viaWGUp == 1400)
        #expect(compacted[0].viaWGDown == 3300)
        #expect(compacted[0].offRouteConn == 1)

        #expect(compacted[1].day == "2026-08-02")
        #expect(compacted[1].totalBytes == 1000)

        // Incremental compaction onto an existing compacted day adds deltas cleanly
        let oldDay1Night = calendar.date(from: DateComponents(year: 2026, month: 8, day: 1, hour: 22, minute: 0))!
        try await db.recordTrafficDelta(
            appID: "app-a",
            hourTimestamp: DatabaseManager.hourTimestamp(for: oldDay1Night),
            upDelta: 100, downDelta: 200, connDelta: 1,
            viaWGUp: 100, viaWGDown: 200, offRouteDelta: 0
        )
        let secondDeleted = try await db.compactHourlyBuckets(olderThanDays: 90, now: now)
        #expect(secondDeleted == 1)

        let compactedAfter = try await db.compactedDailyBuckets(appID: "app-a")
        #expect(compactedAfter[0].upBytes == 1600)
        #expect(compactedAfter[0].downBytes == 3700)
        #expect(compactedAfter[0].connCount == 9)
    }

    @Test("Alerts insert, filtering by appID, ordering, and clear")
    func alertsCRUD() async throws {
        let db = try DatabaseManager.inMemory()
        let t0 = Date(timeIntervalSince1970: 1_765_000_000)

        let a1 = try await db.insertAlert(AlertRecord(timestamp: t0, appID: "app-1", type: .offRoute, detail: "first"))
        let a2 = try await db.insertAlert(AlertRecord(timestamp: t0.addingTimeInterval(5), appID: nil, type: .egressMismatch, detail: "global"))
        let a3 = try await db.insertAlert(AlertRecord(timestamp: t0.addingTimeInterval(10), appID: "app-1", type: .bypassSuspected, detail: "latest"))

        #expect(a1.id > 0)
        #expect(a2.id > a1.id)
        #expect(a3.id > a2.id)

        let all = try await db.recentAlerts(limit: 10)
        #expect(all.map(\.detail) == ["latest", "global", "first"])

        let top2 = try await db.recentAlerts(limit: 2)
        #expect(top2.map(\.detail) == ["latest", "global"])

        let app1Only = try await db.recentAlerts(limit: 10, appID: "app-1")
        #expect(app1Only.map(\.detail) == ["latest", "first"])

        try await db.clearAlerts()
        #expect(try await db.recentAlerts(limit: 10).isEmpty)
    }

    @Test("File-backed SQLite creates parent directories and persists across re-open")
    func fileBackedPersistence() async throws {
        let tempRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-db-test-\(UUID().uuidString)", isDirectory: true)
        let dbURL = tempRoot.appendingPathComponent("nested/routeguard.sqlite")
        defer { try? FileManager.default.removeItem(at: tempRoot) }

        do {
            let db1 = try DatabaseManager(databaseURL: dbURL)
            try await db1.upsertApp(ManagedApp(
                id: "persist-1",
                name: "Slack",
                bundleID: "com.tinyspeck.slackmacgap",
                bundlePath: "/Applications/Slack.app"
            ))
        }

        let db2 = try DatabaseManager(databaseURL: dbURL)
        let fetched = try await db2.fetchApps()
        #expect(fetched.count == 1)
        #expect(fetched[0].id == "persist-1")
    }
}
