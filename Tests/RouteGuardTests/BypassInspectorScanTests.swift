import Foundation
import Testing
@testable import RouteGuardCore

/// Swift 6 并发安全状态容器（用于模拟 Watchdog 并发高频替换 `HealthStatus`，无 `@MainActor` 或 `@unchecked Sendable`）
private actor ConcurrentHealthStore {
    private var current: HealthStatus

    init(initial: HealthStatus = HealthStatus()) {
        self.current = initial
    }

    func replace(_ next: HealthStatus) {
        self.current = next
    }

    func snapshot() -> HealthStatus {
        current
    }
}

@Suite("BypassInspector & EgressProbeRunner Tests (K2/K4)")
struct BypassInspectorScanTests {
    private let chrome = ManagedApp(
        id: "app-chrome",
        name: "Google Chrome",
        bundleID: "com.google.Chrome",
        bundlePath: "/Applications/Google Chrome.app",
        enabled: true
    )

    private let slack = ManagedApp(
        id: "app-slack",
        name: "Slack",
        bundleID: "com.tinyspeck.slackmacgap",
        bundlePath: "/Applications/Slack.app",
        enabled: true
    )

    private let disabledTelegram = ManagedApp(
        id: "app-telegram",
        name: "Telegram",
        bundleID: "ru.keepcoder.Telegram",
        bundlePath: "/Applications/Telegram.app",
        enabled: false
    )

    @Test("Filters loopback, Fake-IP 198.18.0.0/15, Guardian TUN, active TUN IPs, Clash sockets, LISTEN/wildcard and flags real bypasses")
    func lsofParsingAndFiltering() async throws {
        let sampleLsof = """
        COMMAND     PID   USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
        FlClashCo  1001  admin   12u  IPv4 0x1111111111111111      0t0  TCP 127.0.0.1:9090 (LISTEN)
        verge-mih  1002  admin   13u  IPv4 0x1111111111111112      0t0  TCP 192.168.1.50:50001->203.0.113.10:51820 (ESTABLISHED)
        Google\\x20Ch 2001 admin   20u  IPv4 0x2222222222222220      0t0  TCP 127.0.0.1:52000->127.0.0.1:7890 (ESTABLISHED)
        Google\\x20Ch 2001 admin   21u  IPv6 0x2222222222222221      0t0  TCP [::1]:52001->[::1]:7890 (ESTABLISHED)
        Google\\x20Ch 2001 admin   22u  IPv4 0x2222222222222222      0t0  TCP 192.168.1.50:52002->198.18.0.42:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   23u  IPv4 0x2222222222222223      0t0  TCP 192.168.1.50:52003->198.19.255.12:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   24u  IPv4 0x2222222222222224      0t0  TCP 198.20.0.1:52004->1.1.1.1:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   25u  IPv4 0x2222222222222225      0t0  TCP 10.99.0.2:52005->93.184.216.34:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   26u  IPv4 0x2222222222222226      0t0  TCP *:8080 (LISTEN)
        Google\\x20Ch 2001 admin   27u  IPv4 0x2222222222222227      0t0  UDP *:*
        Google\\x20Ch 2001 admin   28u  IPv4 0x2222222222222228      0t0  TCP 192.168.1.50:52008->93.184.216.34:443 (CLOSE_WAIT)
        Google\\x20Ch 2001 admin   29u  IPv4 0x2222222222222229      0t0  TCP 192.168.1.50:52009->93.184.216.34:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   30u  IPv4 0x222222222222222a      0t0  UDP 192.168.1.50:52010->8.8.8.8:443
        Telegram   3001  admin   40u  IPv4 0x3333333333333330      0t0  TCP 192.168.1.50:53000->149.154.167.91:443 (ESTABLISHED)
        """

        let pidPaths: [Int32: String] = [
            1001: "/Applications/FlClash.app/Contents/MacOS/FlClashCore",
            1002: "/Applications/Clash Verge.app/Contents/MacOS/verge-mihomo",
            2001: "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            3001: "/Applications/Telegram.app/Contents/MacOS/Telegram"
        ]

        let db = try DatabaseManager.inMemory()
        let inspector = BypassInspector(
            alertCooldownSeconds: 300,
            lsofRunner: { sampleLsof },
            processPathResolver: { pid in pidPaths[pid] },
            activeTUNIPsProvider: { configured in
                var set = Set<String>()
                for item in configured {
                    let ip = item.split(separator: "/").first.map(String.init) ?? item
                    if !GuardianRouteTable.guardianSelfTUNIPs.contains(ip) {
                        set.insert(ip)
                    }
                }
                return set
            }
        )

        let t0 = Date(timeIntervalSince1970: 1_765_040_000)
        let result = await inspector.scan(
            apps: [chrome, disabledTelegram],
            tunAddresses: ["10.99.0.2/30", "198.20.0.1/30"],
            clashAPIURL: "http://127.0.0.1:9090",
            database: db,
            now: t0
        )

        // Only Chrome's two real physical NIC sockets (TCP ESTABLISHED + UDP connected) should be flagged
        #expect(result.findings.count == 2)
        #expect(result.findings.allSatisfy { $0.appID == chrome.id })
        let remotes = Set(result.findings.map(\.remoteAddress))
        #expect(remotes == ["93.184.216.34:443", "8.8.8.8:443"])

        // Exactly 1 bypass_suspected alert emitted for Chrome and persisted to SQLite
        #expect(result.emittedAlerts.count == 1)
        #expect(result.emittedAlerts[0].type == .bypassSuspected)
        #expect(result.emittedAlerts[0].appID == chrome.id)
        let storedAlerts = try await db.recentAlerts(limit: 10)
        #expect(storedAlerts.count == 1)
        #expect(storedAlerts[0].type == .bypassSuspected)
    }

    @Test("Enforces 5-minute per-app alert cooldown while keeping findings visible")
    func perAppFiveMinuteAlertCooldown() async throws {
        let lsofLineChrome = """
        COMMAND     PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
        Google\\x20Ch 2001 admin   29u  IPv4 0x2222      0t0  TCP 192.168.1.50:52009->93.184.216.34:443 (ESTABLISHED)
        """
        let lsofBoth = lsofLineChrome + "\n" + """
        Slack       4001  admin   15u  IPv4 0x4444      0t0  TCP 192.168.1.50:54001->35.186.224.25:443 (ESTABLISHED)
        """

        let db = try DatabaseManager.inMemory()
        let t0 = Date(timeIntervalSince1970: 1_765_050_000)

        let inspector = BypassInspector(
            alertCooldownSeconds: 300,
            lsofRunner: { lsofLineChrome },
            processPathResolver: { pid in
                pid == 2001 ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : nil
            },
            activeTUNIPsProvider: { _ in [] }
        )

        // t0: first alert emitted
        let scan1 = await inspector.scan(apps: [chrome], database: db, now: t0)
        #expect(scan1.findings.count == 1)
        #expect(scan1.emittedAlerts.count == 1)

        // t0 + 20s and t0 + 299s: findings still returned, alerts suppressed
        let scan2 = await inspector.scan(apps: [chrome], database: db, now: t0.addingTimeInterval(20))
        #expect(scan2.findings.count == 1)
        #expect(scan2.emittedAlerts.isEmpty)

        let scan3 = await inspector.scan(apps: [chrome], database: db, now: t0.addingTimeInterval(299))
        #expect(scan3.findings.count == 1)
        #expect(scan3.emittedAlerts.isEmpty)

        // t0 + 300s: cooldown elapsed, new alert emitted
        let scan4 = await inspector.scan(apps: [chrome], database: db, now: t0.addingTimeInterval(300))
        #expect(scan4.findings.count == 1)
        #expect(scan4.emittedAlerts.count == 1)

        // Separate inspector with both apps verifies independent per-app cooldown
        let multiInspector = BypassInspector(
            alertCooldownSeconds: 300,
            lsofRunner: { lsofBoth },
            processPathResolver: { pid in
                switch pid {
                case 2001: return "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
                case 4001: return "/Applications/Slack.app/Contents/MacOS/Slack"
                default: return nil
                }
            },
            activeTUNIPsProvider: { _ in [] }
        )
        let firstChromeOnly = await multiInspector.scan(apps: [chrome], now: t0)
        #expect(firstChromeOnly.emittedAlerts.map(\.appID) == [chrome.id])

        // 30s later, Chrome is cooling down but Slack alerts immediately
        let bothAt30s = await multiInspector.scan(apps: [chrome, slack], now: t0.addingTimeInterval(30))
        #expect(bothAt30s.findings.count == 2)
        #expect(bothAt30s.emittedAlerts.map(\.appID) == [slack.id])
    }

    @Test("activeTUNLocalIPs excludes Guardian self-TUN IPs and strips CIDR masks")
    func activeTUNLocalIPsExcludesGuardianSelf() {
        let ips = BypassInspector.activeTUNLocalIPs(
            configuredAddresses: [
                "198.20.0.1/30",
                "fdfe:dcba:9877::1/126",
                "198.18.0.1/30",
                "10.77.0.2/24"
            ]
        )
        #expect(!ips.contains("198.20.0.1"))
        #expect(!ips.contains("fdfe:dcba:9877::1"))
        #expect(ips.contains("198.18.0.1"))
        #expect(ips.contains("10.77.0.2"))
    }

    @Test("K2/K4 concurrency stress: rapid HealthStatus tunAddresses mutation during concurrent BypassInspector scans")
    func concurrentHealthMutationAndBypassScanStress() async throws {
        // 真实复现 K2/K4 场景：后台看门狗高频替换 HealthStatus（含动态变化的 tunAddresses），
        // 同时多个并发任务调用 BypassInspector.scan（走真实的 activeTUNLocalIPs + getifaddrs 链路）
        let store = ConcurrentHealthStore(
            initial: HealthStatus(
                coreReachable: true,
                tunConfigEnabled: true,
                tunInterfaceActive: true,
                tunAddresses: ["10.88.0.2/30", "198.18.0.1/30", "198.20.0.1/30"],
                mode: "rule",
                rulesValid: true
            )
        )

        let stressLsof = """
        COMMAND     PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
        Google\\x20Ch 2001 admin   10u  IPv4 0xaaaa      0t0  TCP 10.88.0.2:41000->1.1.1.1:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   11u  IPv4 0xaaab      0t0  TCP 198.18.0.1:41001->198.18.0.99:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   12u  IPv4 0xaaac      0t0  TCP 198.20.0.1:41002->8.8.8.8:443 (ESTABLISHED)
        Google\\x20Ch 2001 admin   13u  IPv4 0xaaad      0t0  TCP 127.0.0.1:41003->127.0.0.1:7890 (ESTABLISHED)
        Google\\x20Ch 2001 admin   14u  IPv4 0xaaae      0t0  TCP 192.168.50.10:54321->93.184.216.34:443 (ESTABLISHED)
        """

        let inspector = BypassInspector(
            alertCooldownSeconds: 300,
            lsofRunner: { stressLsof },
            processPathResolver: { pid in
                pid == 2001 ? "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" : nil
            }
            // 注意：此处不注入 mock activeTUNIPsProvider，直接压测真实 BypassInspector.activeTUNLocalIPs / TUNInterfaceInspector
        )

        let apps = [chrome]
        let baseDate = Date(timeIntervalSince1970: 1_765_060_000)

        let totalVerifiedScans = try await withThrowingTaskGroup(of: Int.self) { group in
            // 写任务：高频替换 HealthStatus，每次重建不同长度与内容的 tunAddresses
            group.addTask {
                for i in 0..<500 {
                    var addresses = ["10.88.0.2/30", "198.18.0.1/30"]
                    if i % 2 == 0 {
                        addresses.append("198.20.0.1/30")
                        addresses.append("fdfe:dcba:9877::1/126")
                    }
                    if i % 3 == 0 {
                        addresses.append("10.88.\(i % 250).\(1 + (i % 200))/30")
                    }
                    let next = HealthStatus(
                        coreReachable: true,
                        tunConfigEnabled: true,
                        tunInterfaceActive: true,
                        tunAddresses: addresses,
                        mode: "rule",
                        rulesValid: true,
                        checkedAt: baseDate.addingTimeInterval(Double(i))
                    )
                    await store.replace(next)
                    if i % 25 == 0 {
                        await Task.yield()
                    }
                }
                return 0
            }

            // 6 个并发扫描任务：每次读取 HealthStatus 快照并执行完整 BypassInspector.scan
            for workerIdx in 0..<6 {
                group.addTask {
                    var scansCompleted = 0
                    for iter in 0..<40 {
                        let healthSnapshot = await store.snapshot()
                        let result = await inspector.scan(
                            apps: apps,
                            health: healthSnapshot,
                            clashAPIURL: "http://127.0.0.1:9090",
                            now: baseDate.addingTimeInterval(Double(workerIdx * 10 + iter))
                        )
                        // 真实断言：TUN/Fake-IP/Guardian/Loopback 均被稳定过滤，物理网卡直连必被检出
                        #expect(result.findings.count == 1)
                        #expect(result.findings[0].appID == "app-chrome")
                        #expect(result.findings[0].localAddress == "192.168.50.10:54321")
                        #expect(result.findings[0].remoteAddress == "93.184.216.34:443")
                        scansCompleted += 1
                    }
                    return scansCompleted
                }
            }

            var sum = 0
            for try await count in group {
                sum += count
            }
            return sum
        }

        #expect(totalVerifiedScans == 240)
    }

    @Test("EgressProbeRunner parses probe JSON, checks expected IP, and logs egress_mismatch alert")
    func egressProbeRunnerMatchAndMismatch() async throws {
        let db = try DatabaseManager.inMemory()
        let now = Date(timeIntervalSince1970: 1_765_070_000)

        let matchingRunner = EgressProbeRunner(commandRunner: { _, _, _ in
            ProbeProcessOutput(
                exitCode: 0,
                stdout: "{\"ip\":\"203.0.113.42\",\"endpoint\":\"https://api.ipify.org?format=json\",\"latencyMs\":87,\"error\":null}\n"
            )
        })

        let okResult = await matchingRunner.runProbe(
            expectedEgressIP: " 203.0.113.42 ",
            database: db,
            now: now
        )
        #expect(okResult.ip == "203.0.113.42")
        #expect(okResult.matchesExpected == true)
        #expect(okResult.latencyMs == 87)
        #expect(okResult.error == nil)
        #expect(try await db.recentAlerts(limit: 10).isEmpty)

        // Mismatched IP records egress_mismatch alert
        let mismatchResult = await matchingRunner.runProbe(
            expectedEgressIP: "198.51.100.7",
            database: db,
            now: now.addingTimeInterval(5)
        )
        #expect(mismatchResult.ip == "203.0.113.42")
        #expect(mismatchResult.matchesExpected == false)
        let alerts = try await db.recentAlerts(limit: 10)
        #expect(alerts.count == 1)
        #expect(alerts[0].type == .egressMismatch)
        #expect(alerts[0].detail.contains("198.51.100.7"))
        #expect(alerts[0].detail.contains("203.0.113.42"))

        // Error payload returns error cleanly without crash
        let failingRunner = EgressProbeRunner(commandRunner: { _, _, _ in
            ProbeProcessOutput(
                exitCode: 1,
                stdout: "{\"ip\":null,\"endpoint\":\"https://icanhazip.com\",\"latencyMs\":5000,\"error\":\"timed out\"}\n"
            )
        })
        let failResult = await failingRunner.runProbe(expectedEgressIP: "198.51.100.7", database: db, now: now)
        #expect(failResult.ip == nil)
        #expect(failResult.matchesExpected == false)
        #expect(failResult.error == "timed out")
    }
}
