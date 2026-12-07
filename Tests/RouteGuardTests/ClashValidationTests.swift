import Foundation
import Darwin
import Testing
@testable import RouteGuardCore

@Suite("Clash Validation & Control Plane Tests")
struct ClashValidationTests {
    // MARK: - Endpoint Security

    @Test("Allows loopback HTTP endpoints and local Unix Domain Sockets")
    func allowsLoopbackAndUnixSocketEndpoints() throws {
        let loopbackCases = [
            "http://127.0.0.1:9090",
            "127.0.0.1:9097",
            "http://localhost:9090",
            "http://[::1]:9090"
        ]
        for raw in loopbackCases {
            let endpoint = try ClashConfigDiscovery.validateEndpoint(raw)
            if case .http = endpoint {
                // ok
            } else {
                Issue.record("Expected HTTP endpoint for \(raw)")
            }
        }

        let uds1 = try ClashConfigDiscovery.validateEndpoint("unix:///var/run/clash-verge-service/users/501/verge-mihomo.sock")
        #expect(uds1 == .unixSocket("/var/run/clash-verge-service/users/501/verge-mihomo.sock"))

        let uds2 = try ClashConfigDiscovery.validateEndpoint("/tmp/mihomo.sock")
        #expect(uds2 == .unixSocket("/tmp/mihomo.sock"))
    }

    @Test("Rejects non-loopback hosts and malformed endpoints")
    func rejectsNonLoopbackAndMalformedEndpoints() {
        let nonLoopbackHosts = [
            "http://192.168.1.10:9090",
            "http://10.0.0.1:9090",
            "http://example.com:9090",
            "http://0.0.0.0:9090"
        ]
        for raw in nonLoopbackHosts {
            #expect(throws: ClashAPIError.self) {
                _ = try ClashAPIClient(urlString: raw, secret: "super-secret")
            }
            do {
                _ = try ClashEndpoint.parse(raw)
                Issue.record("Expected nonLoopbackRejected for \(raw)")
            } catch let err as ClashAPIError {
                if case .nonLoopbackRejected = err {
                    // ok
                } else {
                    Issue.record("Expected nonLoopbackRejected, got \(err)")
                }
            } catch {
                Issue.record("Unexpected error: \(error)")
            }
        }

        let malformed = [
            "",
            "   ",
            "unix:///var/run/../etc/passwd",
            "/tmp/../secret.sock",
            "http://127.0.0.1:9090\r\nX-Injected: 1",
            "ftp://127.0.0.1:9090"
        ]
        for raw in malformed {
            do {
                _ = try ClashEndpoint.parse(raw)
                Issue.record("Expected invalidEndpoint for \(raw)")
            } catch let err as ClashAPIError {
                if case .invalidEndpoint = err {
                    // ok
                } else {
                    Issue.record("Expected invalidEndpoint, got \(err)")
                }
            } catch {
                Issue.record("Unexpected error: \(error)")
            }
        }
    }

    @Test("ClashAPIClient redacts secret from descriptions and decodes chunked bodies")
    func clientSecretRedactionAndChunkedDecode() throws {
        let secret = "my-ultra-secret-token-999"
        let client = try ClashAPIClient(urlString: "http://127.0.0.1:9090", secret: secret)
        #expect(!client.description.contains(secret))
        #expect(!client.debugDescription.contains(secret))

        let validChunked = Data("8\r\n{\"mode\":\r\n7;foo=bar\r\n\"rule\"}\r\n0\r\n\r\n".utf8)
        let decoded = try ClashAPIClient.decodeChunkedBody(validChunked)
        #expect(String(data: decoded, encoding: .utf8) == "{\"mode\":\"rule\"}")

        let malformedChunked = Data("ZZ\r\nbad\r\n0\r\n\r\n".utf8)
        #expect(throws: ClashAPIError.self) {
            _ = try ClashAPIClient.decodeChunkedBody(malformedChunked)
        }
    }

    @Test("ClashAPIClient communicates over local Unix Domain Socket with Bearer auth and chunked response")
    func unixDomainSocketRoundTrip() async throws {
        // 使用 /tmp 短路径避免 sockaddr_un.sun_path 104 字节上限
        let sockPath = "/tmp/rg-test-\(UUID().uuidString.prefix(8)).sock"
        defer { unlink(sockPath) }

        let serverFD = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(serverFD >= 0)
        defer { _ = Darwin.close(serverFD) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        let bytes = Array(sockPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            raw.initializeMemory(as: UInt8.self, repeating: 0)
            for (i, b) in bytes.enumerated() { raw[i] = b }
        }

        let bindRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.bind(serverFD, sockPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        #expect(bindRC == 0)
        #expect(Darwin.listen(serverFD, 4) == 0)

        let expectedSecret = "uds-secret-xyz"
        let capturedRequest = LockedBox<String>("")

        let serverTask = Task.detached {
            let clientFD = Darwin.accept(serverFD, nil, nil)
            guard clientFD >= 0 else { return }
            defer { _ = Darwin.close(clientFD) }

            var buf = [UInt8](repeating: 0, count: 4096)
            let n = Darwin.recv(clientFD, &buf, buf.count, 0)
            if n > 0 {
                let reqStr = String(decoding: buf[0..<n], as: UTF8.self)
                capturedRequest.set(reqStr)
            }

            let json = #"{"mode":"rule","ipv6":false,"find-process-mode":"always","tun":{"enable":true}}"#
            let chunk1 = String(json.prefix(20))
            let chunk2 = String(json.dropFirst(20))
            let response =
                "HTTP/1.1 200 OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Transfer-Encoding: chunked\r\n" +
                "\r\n" +
                "\(String(chunk1.utf8.count, radix: 16))\r\n\(chunk1)\r\n" +
                "\(String(chunk2.utf8.count, radix: 16))\r\n\(chunk2)\r\n" +
                "0\r\n\r\n"
            let respBytes = Array(response.utf8)
            _ = respBytes.withUnsafeBytes { ptr in
                Darwin.send(clientFD, ptr.baseAddress, ptr.count, 0)
            }
        }

        let client = try ClashAPIClient(urlString: "unix://\(sockPath)", secret: expectedSecret, timeoutInterval: 3.0)
        let config = try await client.getConfig()
        await serverTask.value

        #expect(config.mode == "rule")
        #expect(config.ipv6 == false)
        #expect(config.findProcessMode == "always")
        #expect(config.tun?.enable == true)

        let rawReq = capturedRequest.get()
        #expect(rawReq.contains("GET /configs HTTP/1.1"))
        #expect(rawReq.contains("Authorization: Bearer \(expectedSecret)"))
    }

    // MARK: - Discovery

    @Test("ClashConfigDiscovery parses FlClash YAML and prioritizes Clash Verge Service Mode Unix Socket")
    func configDiscoveryInTempDirectories() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-discovery-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let flDir = root.appendingPathComponent("flclash", isDirectory: true)
        let vergeDir = root.appendingPathComponent("verge", isDirectory: true)
        let sockFile = root.appendingPathComponent("verge-mihomo.sock")
        try FileManager.default.createDirectory(at: flDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vergeDir, withIntermediateDirectories: true)

        // FlClash config with :9090 shorthand, inline comment, and quoted secret
        let flYAML = """
        # FlClash generated
        external-controller: ':9090' # local port
        secret: "fl-secret#123"
        mode: rule
        """
        try flYAML.write(to: flDir.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)

        // Verge sidecar config
        let vergeYAML = """
        external-controller: 127.0.0.1:9097 # sidecar
        secret: 'verge''s-secret'
        """
        try vergeYAML.write(to: vergeDir.appendingPathComponent("clash-verge.yaml"), atomically: true, encoding: .utf8)

        // Case 1: Service socket does NOT exist -> Sidecar loopback HTTP
        let discoverySidecar = ClashConfigDiscovery(
            flClashDir: flDir,
            vergeDir: vergeDir,
            serviceSocketPath: sockFile.path
        )
        let flResult = discoverySidecar.discoverFlClash()
        #expect(flResult?.apiURL == "http://127.0.0.1:9090")
        #expect(flResult?.secret == "fl-secret#123")

        let vergeSidecar = discoverySidecar.discoverClashVerge()
        #expect(vergeSidecar?.isServiceMode == false)
        #expect(vergeSidecar?.apiURL == "http://127.0.0.1:9097")
        #expect(vergeSidecar?.secret == "verge's-secret")

        // Case 2: Service socket EXISTS -> Prioritizes Unix Domain Socket
        try Data().write(to: sockFile)
        let vergeService = discoverySidecar.discoverClashVerge()
        #expect(vergeService?.isServiceMode == true)
        #expect(vergeService?.apiURL == "unix://\(sockFile.path)")
        #expect(vergeService?.secret == "verge's-secret")

        // Auto discover prefers Service Mode Verge when both exist
        let preferred = discoverySidecar.discover()
        #expect(preferred?.accessMode == .vergeController)
        #expect(preferred?.isServiceMode == true)
        #expect(preferred?.detectedClients == [.flClashController, .vergeController])
    }

    // MARK: - Rule Order & K5 Outbound Safety

    @Test("Validates rule order with /32 WireGuard DIRECT preservation and allowLAN toggle")
    func ruleOrderValidation() {
        let rulesWithWGAndLAN: [ClashRule] = [
            ClashRule(type: "IP-CIDR", payload: "203.0.113.10/32", proxy: "DIRECT"),
            ClashRule(type: "GEOIP", payload: "LAN", proxy: "DIRECT"),
            ClashRule(type: "IP-CIDR", payload: "192.168.0.0/16", proxy: "DIRECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG"),
            ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
        ]

        let validWithLAN = ClashConfigDiscovery.validateRuleOrder(
            rules: rulesWithWGAndLAN,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: true
        )
        #expect(validWithLAN.isValid)
        #expect(validWithLAN.blockRuleIndex == 3)
        #expect(validWithLAN.managedRuleIndex == 4)

        // allowLAN == false 时，前置 LAN 规则不得放行
        let invalidWithoutLAN = ClashConfigDiscovery.validateRuleOrder(
            rules: rulesWithWGAndLAN,
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false
        )
        #expect(!invalidWithoutLAN.isValid)
        #expect(invalidWithoutLAN.issues.count == 2)

        // 仅保留 /32 防自环规则时，allowLAN == false 也合法
        let rulesOnlyWG: [ClashRule] = [
            ClashRule(type: "IP-CIDR", payload: "203.0.113.10/32", proxy: "DIRECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG"),
            ClashRule(type: "MATCH", payload: "", proxy: "DIRECT")
        ]
        #expect(ClashRuleValidator.validateRuleOrder(rules: rulesOnlyWG, wgOutboundName: "US-Oregon-WG", allowLAN: false).isValid)

        // 顺序颠倒（managed-apps 在 managed-apps-block 之前）必须判错
        let reversed: [ClashRule] = [
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT")
        ]
        #expect(!ClashRuleValidator.validateRuleOrder(rules: reversed, wgOutboundName: "US-Oregon-WG", allowLAN: false).isValid)

        // 置顶规则前存在非白名单规则必须判错
        let hijacked: [ClashRule] = [
            ClashRule(type: "DOMAIN-SUFFIX", payload: "google.com", proxy: "DIRECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-Oregon-WG")
        ]
        #expect(!ClashRuleValidator.validateRuleOrder(rules: hijacked, wgOutboundName: "US-Oregon-WG", allowLAN: true).isValid)
    }

    @Test("Regression: Accepts Mihomo /rules hyphenless type names (IPCIDR, IPCIDR6, RuleSet) preceding pinned fence rules")
    func mihomoHyphenlessRuleTypesValidation() {
        // Real Mihomo v1.19.x /rules response uses "IPCIDR", "IPCIDR6", "RuleSet" (without hyphens)
        let mihomoLiveRules: [ClashRule] = [
            ClashRule(type: "IPCIDR", payload: "35.212.194.50/32", proxy: "DIRECT"),
            ClashRule(type: "IPCIDR", payload: "127.0.0.0/8", proxy: "DIRECT"),
            ClashRule(type: "IPCIDR6", payload: "::1/128", proxy: "DIRECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-Reality"),
            ClashRule(type: "Match", payload: "", proxy: "PROXY")
        ]
        let result = ClashRuleValidator.validateRuleOrder(
            rules: mihomoLiveRules,
            wgOutboundName: "US-Oregon-Reality",
            allowLAN: false
        )
        #expect(result.isValid)
        #expect(result.issues.isEmpty)
        #expect(result.blockRuleIndex == 3)
        #expect(result.managedRuleIndex == 4)

        // allowLAN == true also accepts hyphenless IPCIDR private ranges and RuleSet private/LAN
        let mihomoLANRules: [ClashRule] = [
            ClashRule(type: "IPCIDR", payload: "35.212.194.50/32", proxy: "DIRECT"),
            ClashRule(type: "IPCIDR", payload: "192.168.0.0/16", proxy: "DIRECT"),
            ClashRule(type: "RuleSet", payload: "private-lan", proxy: "DIRECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RuleSet", payload: "managed-apps", proxy: "US-Oregon-Reality")
        ]
        #expect(ClashRuleValidator.validateRuleOrder(rules: mihomoLANRules, wgOutboundName: "US-Oregon-Reality", allowLAN: true).isValid)
        #expect(!ClashRuleValidator.validateRuleOrder(rules: mihomoLANRules, wgOutboundName: "US-Oregon-Reality", allowLAN: false).isValid)
    }

    @Test("Regression: ClashConfigDiscovery.readDNSConfig parses dns.respect-rules and dns.ipv6 from disk YAML when Mihomo /configs omits dns")
    func dnsConfigDiskFallbackParsing() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-dns-fallback-\(UUID().uuidString)", isDirectory: true)
        let flDir = root.appendingPathComponent("flclash", isDirectory: true)
        let vergeDir = root.appendingPathComponent("verge", isDirectory: true)
        try FileManager.default.createDirectory(at: flDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vergeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let flYAML = """
        mode: rule
        ipv6: false
        dns:
          enable: true
          ipv6: false
          respect-rules: true # enabled
          nameserver:
            - https://doh.pub/dns-query
        tun:
          enable: true
        """
        try flYAML.write(to: flDir.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)

        let vergeFlatDNS = """
        enable: true
        ipv6: false
        respect-rules: true
        """
        try vergeFlatDNS.write(to: vergeDir.appendingPathComponent("dns_config.yaml"), atomically: true, encoding: .utf8)

        let discovery = ClashConfigDiscovery(flClashDir: flDir, vergeDir: vergeDir)
        let flDNS = try #require(discovery.readDNSConfig(for: .flClashController))
        #expect(flDNS.enable == true)
        #expect(flDNS.ipv6 == false)
        #expect(flDNS.respectRules == true)

        let vergeDNS = try #require(discovery.readDNSConfig(for: .vergeController))
        #expect(vergeDNS.enable == true)
        #expect(vergeDNS.ipv6 == false)
        #expect(vergeDNS.respectRules == true)
    }

    @Test("K5 v1.4 Outbound safety allows any concrete proxy leaf node and rejects strategy groups or built-in non-proxy outbounds")
    func k5OutboundSafetyValidation() {
        let proxies: [String: ClashProxyInfo] = [
            "US-WG": ClashProxyInfo(name: "US-WG", type: "WireGuard"),
            "JP-WG-Lower": ClashProxyInfo(name: "JP-WG-Lower", type: "wireguard"),
            "US-Reality": ClashProxyInfo(name: "US-Reality", type: "Vless"),
            "SS-Leaf": ClashProxyInfo(name: "SS-Leaf", type: "Shadowsocks"),
            "Trojan-HK": ClashProxyInfo(name: "Trojan-HK", type: "Trojan"),
            "Hy2-SG": ClashProxyInfo(name: "Hy2-SG", type: "Hysteria2"),
            "SelectorGroup": ClashProxyInfo(name: "SelectorGroup", type: "Selector", now: "US-WG", all: ["US-WG", "DIRECT"]),
            "FallbackGroup": ClashProxyInfo(name: "FallbackGroup", type: "Fallback", now: "US-WG", all: ["US-WG", "DIRECT"]),
            "URLTestGroup": ClashProxyInfo(name: "URLTestGroup", type: "URLTest", now: "US-WG", all: ["US-WG"]),
            "LoadBalanceGroup": ClashProxyInfo(name: "LoadBalanceGroup", type: "LoadBalance", all: ["US-WG"]),
            "DIRECT": ClashProxyInfo(name: "DIRECT", type: "Direct"),
            "REJECT": ClashProxyInfo(name: "REJECT", type: "Reject"),
            "REJECT-DROP": ClashProxyInfo(name: "REJECT-DROP", type: "RejectDrop"),
            "PASS": ClashProxyInfo(name: "PASS", type: "Pass"),
            "COMPATIBLE": ClashProxyInfo(name: "COMPATIBLE", type: "Compatible")
        ]

        for validLeaf in ["US-WG", "JP-WG-Lower", "US-Reality", "SS-Leaf", "Trojan-HK", "Hy2-SG"] {
            #expect(ClashConfigDiscovery.validateOutboundSafety(outboundName: validLeaf, proxies: proxies) == .validProxyLeaf)
        }
        #expect(ClashConfigDiscovery.validateOutboundSafety(outboundName: "", proxies: proxies) == .notConfigured)
        #expect(ClashConfigDiscovery.validateOutboundSafety(outboundName: "NonExistent", proxies: proxies) == .missing(name: "NonExistent"))

        for group in ["SelectorGroup", "FallbackGroup", "URLTestGroup", "LoadBalanceGroup"] {
            let status = ClashConfigDiscovery.validateOutboundSafety(outboundName: group, proxies: proxies)
            if case .strategyGroup = status {
                #expect(!status.isValid)
            } else {
                Issue.record("Expected strategyGroup for \(group), got \(status)")
            }
        }

        for builtIn in ["DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"] {
            let status = ClashConfigDiscovery.validateOutboundSafety(outboundName: builtIn, proxies: proxies)
            if case .builtInNonProxy = status {
                #expect(!status.isValid)
            } else {
                Issue.record("Expected builtInNonProxy for \(builtIn), got \(status)")
            }
        }
    }

    @Test("K6 ClashConfigDiscovery reads Verge external-controller-unix and prioritizes running client")
    func k6VergeSidecarUnixSocketAndRunningClientPriority() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-k6-\(UUID().uuidString)", isDirectory: true)
        let flDir = root.appendingPathComponent("flclash", isDirectory: true)
        let vergeDir = root.appendingPathComponent("verge", isDirectory: true)
        try FileManager.default.createDirectory(at: flDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vergeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let fakeUnixSock = root.appendingPathComponent("verge-mihomo.sock")
        try "".write(to: fakeUnixSock, atomically: true, encoding: .utf8)

        try """
        external-controller: "127.0.0.1:9090"
        secret: "flclash-secret-123"
        """.write(to: flDir.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)

        try """
        external-controller: ''
        external-controller-unix: \(fakeUnixSock.path)
        secret: "verge-secret-456"
        """.write(to: vergeDir.appendingPathComponent("clash-verge.yaml"), atomically: true, encoding: .utf8)

        let discovery = ClashConfigDiscovery(
            flClashDir: flDir,
            vergeDir: vergeDir,
            serviceSocketPath: root.appendingPathComponent("nonexistent-service.sock").path
        )

        let verge = try #require(discovery.discoverClashVerge())
        #expect(verge.apiURL == "unix://\(fakeUnixSock.path)")
        #expect(verge.secret == "verge-secret-456")
        #expect(!verge.isServiceMode)

        let runningFl = try #require(discovery.discover(preferredMode: nil, runningClients: [.flClashController]))
        #expect(runningFl.accessMode == .flClashController)
        #expect(runningFl.apiURL == "http://127.0.0.1:9090")

        let runningVerge = try #require(discovery.discover(preferredMode: nil, runningClients: [.vergeController]))
        #expect(runningVerge.accessMode == .vergeController)
        #expect(runningVerge.apiURL == "unix://\(fakeUnixSock.path)")
    }

    @Test("Regression: ClashConfigDiscovery respects Verge 2.5.x empty external-controller and enable_external_controller=false instead of stale config.yaml")
    func vergeDisabledTCPControllerPrefersConfiguredUnixSocketAndListsCandidates() throws {
        let root = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-verge-disc-\(UUID().uuidString)", isDirectory: true)
        let flDir = root.appendingPathComponent("flclash", isDirectory: true)
        let vergeDir = root.appendingPathComponent("verge", isDirectory: true)
        try FileManager.default.createDirectory(at: flDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: vergeDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: root) }

        let serviceSock = root.appendingPathComponent("service-verge-mihomo.sock")
        let sidecarSock = root.appendingPathComponent("sidecar-verge-mihomo.sock")

        // Real Clash Verge Rev 2.5.x state when stopped:
        // clash-verge.yaml explicitly sets external-controller: '' and points external-controller-unix to sidecar socket;
        // verge.yaml sets enable_external_controller: false;
        // stale config.yaml still contains external-controller: 127.0.0.1:9097.
        try """
        external-controller: ''
        external-controller-unix: \(sidecarSock.path)
        secret: verge-runtime-secret
        """.write(to: vergeDir.appendingPathComponent("clash-verge.yaml"), atomically: true, encoding: .utf8)

        try """
        enable_external_controller: false
        """.write(to: vergeDir.appendingPathComponent("verge.yaml"), atomically: true, encoding: .utf8)

        try """
        external-controller: 127.0.0.1:9097
        secret: verge-runtime-secret
        """.write(to: vergeDir.appendingPathComponent("config.yaml"), atomically: true, encoding: .utf8)

        let discovery = ClashConfigDiscovery(
            flClashDir: flDir,
            vergeDir: vergeDir,
            serviceSocketPath: serviceSock.path
        )

        // When neither socket exists yet (Verge stopped), primary endpoint must be the configured Unix socket (not stale 127.0.0.1:9097)
        let whenStopped = try #require(discovery.discoverClashVerge())
        #expect(whenStopped.apiURL == "unix://\(sidecarSock.path)")
        #expect(!whenStopped.isServiceMode)

        // When Service Socket comes online, discoverCandidates lists Service Socket first, then Sidecar, then fallback HTTP
        try Data().write(to: serviceSock)
        let candidates = discovery.discoverCandidates(for: .vergeController)
        #expect(candidates.first?.apiURL == "unix://\(serviceSock.path)")
        #expect(candidates.first?.isServiceMode == true)
        #expect(candidates.contains(where: { $0.apiURL == "unix://\(sidecarSock.path)" }))
    }

    // MARK: - FlClash Patcher & Override Snippet

    @Test("FlClashConfigPatcher patches idempotently, preserves single .routeguard.bak, syncs hashed path, and force-reloads")
    func flClashPatcherFlow() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-flclash-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let hashedRulesDir = dir
            .appendingPathComponent("profiles/providers/prof1/rules", isDirectory: true)
        try FileManager.default.createDirectory(at: hashedRulesDir, withIntermediateDirectories: true)

        let patcher = FlClashConfigPatcher(flClashDir: dir)
        let managedHashFile = hashedRulesDir.appendingPathComponent(FlClashConfigPatcher.md5Hex(patcher.managedRuleFileURL.path))
        let blockHashFile = hashedRulesDir.appendingPathComponent(FlClashConfigPatcher.md5Hex(patcher.blockRuleFileURL.path))
        try "old".write(to: managedHashFile, atomically: true, encoding: .utf8)
        try "old".write(to: blockHashFile, atomically: true, encoding: .utf8)

        let originalConfig = """
        mode: global
        ipv6: true
        dns:
          enable: true
          ipv6: true
          respect-rules: false
        rules:
          - IP-CIDR,203.0.113.5/32,DIRECT
          - DOMAIN-SUFFIX,example.com,DIRECT
          - MATCH,PROXY
        """
        try originalConfig.write(to: patcher.configFileURL, atomically: true, encoding: .utf8)

        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)

        let mock = MockClashController(rules: [
            ClashRule(type: "IP-CIDR", payload: "203.0.113.5/32", proxy: "DIRECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps-block", proxy: "REJECT"),
            ClashRule(type: "RULE-SET", payload: "managed-apps", proxy: "US-WG"),
            ClashRule(type: "MATCH", payload: "", proxy: "PROXY")
        ])

        let result1 = try await patcher.applyAndReload(
            ruleSets: ruleSets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            client: mock
        )
        #expect(result1.ruleValidation?.isValid == true)
        #expect(result1.syncedHashedPaths.count == 2)
        #expect(try String(contentsOf: managedHashFile, encoding: .utf8) == ruleSets.managedYAML)
        #expect(try String(contentsOf: blockHashFile, encoding: .utf8) == ruleSets.blockYAML)

        let patched1 = try String(contentsOf: patcher.configFileURL, encoding: .utf8)
        let backupURL = URL(fileURLWithPath: patcher.configFileURL.path + ".routeguard.bak")
        #expect(try String(contentsOf: backupURL, encoding: .utf8) == originalConfig)

        // 校验规则顺序：/32 在最前，随后 block -> managed -> 其他
        let lines = patched1.components(separatedBy: "\n")
        let wgIdx = lines.firstIndex { $0.contains("203.0.113.5/32") }
        let blockIdx = lines.firstIndex { $0.contains("RULE-SET,managed-apps-block,REJECT") }
        let managedIdx = lines.firstIndex { $0.contains("RULE-SET,managed-apps,US-WG") }
        let domainIdx = lines.firstIndex { $0.contains("DOMAIN-SUFFIX,example.com,DIRECT") }
        #expect(wgIdx != nil && blockIdx != nil && managedIdx != nil && domainIdx != nil)
        #expect(wgIdx! < blockIdx! && blockIdx! < managedIdx! && managedIdx! < domainIdx!)

        // 二次修补必须幂等且不覆盖 .routeguard.bak
        _ = try await patcher.applyAndReload(
            ruleSets: ruleSets,
            wgOutboundName: "US-WG",
            allowLAN: false,
            client: mock
        )
        let patched2 = try String(contentsOf: patcher.configFileURL, encoding: .utf8)
        #expect(patched2 == patched1)
        #expect(try String(contentsOf: backupURL, encoding: .utf8) == originalConfig)

        let reloads = await mock.reloadCalls
        #expect(reloads.count == 2)
        #expect(reloads[0].force == true)
        let updatedProviders = await mock.updatedRuleProviders
        #expect(updatedProviders == ["managed-apps-block", "managed-apps", "managed-apps-block", "managed-apps"])
    }

    @Test("W9B: FlClashConfigPatcher.syncAndVerifyRuleProviders verifies live Clash provider counts and flags stale 0-rule providers")
    func flClashSyncAndVerifyRuleProviders() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-flclash-verify-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let hashedRulesDir = dir
            .appendingPathComponent("profiles/providers/prof1/rules", isDirectory: true)
        try FileManager.default.createDirectory(at: hashedRulesDir, withIntermediateDirectories: true)

        let patcher = FlClashConfigPatcher(flClashDir: dir)
        let managedHashFile = hashedRulesDir.appendingPathComponent(FlClashConfigPatcher.md5Hex(patcher.managedRuleFileURL.path))
        let blockHashFile = hashedRulesDir.appendingPathComponent(FlClashConfigPatcher.md5Hex(patcher.blockRuleFileURL.path))
        try "stale".write(to: managedHashFile, atomically: true, encoding: .utf8)
        try "stale".write(to: blockHashFile, atomically: true, encoding: .utf8)

        let app = ManagedApp(name: "Chrome", bundleID: "com.google.Chrome", bundlePath: "/Applications/Google Chrome.app")
        let ruleSets = RuleGenerator.generate(apps: [app], masterEnabled: true, blockAllManaged: false)
        let expectedManaged = ruleSets.managedRules.count
        let expectedBlock = ruleSets.blockRules.count
        #expect(expectedManaged > 0)
        #expect(expectedBlock == 0)

        let mock = MockClashController(ruleProviders: [
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: expectedBlock),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: expectedManaged)
        ])

        // 1. Exact provider counts -> returns true, syncs rule files & calls updateRuleProvider for both
        let verified = try await patcher.syncAndVerifyRuleProviders(
            ruleSets: ruleSets,
            expectedManagedCount: expectedManaged,
            expectedBlockCount: expectedBlock,
            client: mock
        )
        #expect(verified == true)
        #expect(try String(contentsOf: patcher.managedRuleFileURL, encoding: .utf8) == ruleSets.managedYAML)
        #expect(try String(contentsOf: managedHashFile, encoding: .utf8) == ruleSets.managedYAML)
        #expect(try String(contentsOf: blockHashFile, encoding: .utf8) == ruleSets.blockYAML)
        #expect(await mock.updatedRuleProviders == ["managed-apps-block", "managed-apps"])

        // 2. Stale managed-apps ruleCount=0 -> returns false (caller falls back to applyAndReload)
        await mock.setRuleProviders([
            "managed-apps-block": ClashRuleProvider(name: "managed-apps-block", behavior: "classical", ruleCount: 0),
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: 0)
        ])
        let staleVerified = try await patcher.syncAndVerifyRuleProviders(
            ruleSets: ruleSets,
            expectedManagedCount: expectedManaged,
            expectedBlockCount: expectedBlock,
            client: mock
        )
        #expect(staleVerified == false)

        // 3. Missing provider -> returns false
        await mock.setRuleProviders([
            "managed-apps": ClashRuleProvider(name: "managed-apps", behavior: "classical", ruleCount: expectedManaged)
        ])
        let missingVerified = try await patcher.syncAndVerifyRuleProviders(
            ruleSets: ruleSets,
            expectedManagedCount: expectedManaged,
            expectedBlockCount: expectedBlock,
            client: mock
        )
        #expect(missingVerified == false)
    }

    @Test("OverrideSnippetGenerator produces FlClash YAML and Clash Verge JS snippets")
    func overrideSnippetGeneration() {
        let yaml = OverrideSnippetGenerator.generateFlClashYAMLSnippet(
            wgOutboundName: "US-Oregon-WG",
            allowLAN: true,
            managedProviderName: "custom-apps",
            blockProviderName: "custom-block"
        )
        #expect(yaml.contains("mode: rule"))
        #expect(yaml.contains("GEOIP,LAN,DIRECT"))
        #expect(yaml.contains("RULE-SET,custom-block,REJECT"))
        #expect(yaml.contains("RULE-SET,custom-apps,US-Oregon-WG"))

        let js = OverrideSnippetGenerator.generateClashVergeJSSnippet(
            wgOutboundName: "US-Oregon-WG",
            allowLAN: false,
            managedRules: ["PROCESS-NAME-REGEX,^Chrome( |$)"]
        )
        #expect(js.contains("function main(config, profileName)"))
        #expect(js.contains("US-Oregon-WG"))
        #expect(js.contains("PROCESS-NAME-REGEX,^Chrome( |$)"))
    }
}

private final class LockedBox<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) {
        self.value = value
    }

    func set(_ newValue: T) {
        lock.lock()
        value = newValue
        lock.unlock()
    }

    func get() -> T {
        lock.lock()
        defer { lock.unlock() }
        return value
    }
}
