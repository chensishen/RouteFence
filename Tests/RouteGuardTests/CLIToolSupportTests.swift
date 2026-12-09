import Foundation
import Testing
@testable import RouteGuardCore

@Suite("CLI Tool Support Tests")
struct CLIToolSupportTests {
    // MARK: - Helpers

    private func makeSandbox() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-cli-tests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private func writeExecutableMachOStub(at url: URL, magic: [UInt8] = [0xCF, 0xFA, 0xED, 0xFE]) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        var data = Data(magic)
        data.append(contentsOf: [UInt8](repeating: 0, count: 28))
        try data.write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    private func writeExecutableScript(at url: URL, content: String) throws {
        try FileManager.default.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
        try Data(content.utf8).write(to: url)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: url.path)
    }

    // MARK: - 1. ManagedApp.isCLITool & Persistence Parity

    @Test("ManagedApp.isCLITool distinguishes .app bundles from CLI tools without breaking Codable or SQLite")
    func managedAppIsCLIToolAndPersistence() async throws {
        let chrome = ManagedApp(
            id: "app-chrome",
            name: "Google Chrome",
            bundleID: "com.google.Chrome",
            bundlePath: "/Applications/Google Chrome.app"
        )
        #expect(!chrome.isCLITool)

        let claude = ManagedApp(
            id: "cli-claude",
            name: "Claude Code",
            bundleID: "cli:claude-code",
            bundlePath: "/usr/local/bin/claude",
            extraPaths: ["/Users/admin/.local/share/claude/versions"]
        )
        #expect(claude.isCLITool)

        // Custom CLI without cli: prefix is still recognized as CLI tool
        let custom = ManagedApp(
            id: "custom-tool",
            name: "My Tool",
            bundleID: "custom.tool",
            bundlePath: "/opt/homebrew/bin/my-tool"
        )
        #expect(custom.isCLITool)

        // Codable round-trip
        let encoded = try JSONEncoder().encode(claude)
        let decoded = try JSONDecoder().decode(ManagedApp.self, from: encoded)
        #expect(decoded == claude)
        #expect(decoded.isCLITool)

        // SQLite persistence round-trip
        let db = try DatabaseManager.inMemory()
        try await db.upsertApp(claude)
        let fetched = try await db.fetchApps()
        #expect(fetched.count == 1)
        #expect(fetched[0].bundleID == "cli:claude-code")
        #expect(fetched[0].bundlePath == "/usr/local/bin/claude")
        #expect(fetched[0].isCLITool)
    }

    // MARK: - 2. Symlink Helpers & Binary Inspection

    @Test("AppPathMatcher.resolveSymlinkPath and CLIToolDiscovery.inspectExecutable classify Mach-O, scripts, and directories")
    func symlinkAndBinaryInspection() throws {
        let sandbox = try makeSandbox()
        defer { try? FileManager.default.removeItem(at: sandbox) }

        let targetBin = sandbox.appendingPathComponent("releases/1.0.0/bin/mybin")
        try writeExecutableMachOStub(at: targetBin, magic: [0xFE, 0xED, 0xFA, 0xCF])

        let symlinkBin = sandbox.appendingPathComponent("bin/mybin")
        try FileManager.default.createDirectory(at: symlinkBin.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: symlinkBin, withDestinationURL: targetBin)

        let resolved = try #require(AppPathMatcher.resolveSymlinkPath(symlinkBin.path))
        #expect(resolved.hasSuffix("/releases/1.0.0/bin/mybin"))
        #expect(AppPathMatcher.resolveSymlinkPath(sandbox.appendingPathComponent("does-not-exist").path) == nil)

        #expect(CLIToolDiscovery.inspectExecutable(at: symlinkBin.path) == .nativeMachO)
        #expect(CLIToolDiscovery.inspectExecutable(at: targetBin.path).isScriptWrapper == false)
        #expect(CLIToolDiscovery.inspectExecutable(at: sandbox.path) == .directory)

        let nodeScript = sandbox.appendingPathComponent("bin/gemini")
        try writeExecutableScript(at: nodeScript, content: "#!/usr/bin/env node\nconsole.log('hi');\n")
        #expect(CLIToolDiscovery.inspectExecutable(at: nodeScript.path) == .script(interpreter: "node"))
        #expect(CLIToolDiscovery.inspectExecutable(at: nodeScript.path).isScriptWrapper == true)

        let denoScript = sandbox.appendingPathComponent("bin/deno-tool")
        try writeExecutableScript(at: denoScript, content: "#!/usr/bin/env -S deno run\n")
        #expect(CLIToolDiscovery.inspectExecutable(at: denoScript.path) == .script(interpreter: "deno"))

        let pyScript = sandbox.appendingPathComponent("bin/aider")
        try writeExecutableScript(at: pyScript, content: "#!/opt/homebrew/bin/python3.12\nprint('hi')\n")
        #expect(CLIToolDiscovery.inspectExecutable(at: pyScript.path) == .script(interpreter: "python3.12"))
    }

    // MARK: - 3. CLIToolDiscovery.discoverInstalledTools

    @Test("discoverInstalledTools discovers symlinked Codex, Orca-installed Claude, script-wrapped Gemini, and multi-binary Antigravity")
    func discoverInstalledToolsInSandbox() throws {
        let sandbox = try makeSandbox()
        defer { try? FileManager.default.removeItem(at: sandbox) }

        let home = sandbox.appendingPathComponent("home", isDirectory: true)
        let extraSearchBin = sandbox.appendingPathComponent("usr-local-bin", isDirectory: true)
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: extraSearchBin, withIntermediateDirectories: true)

        // 1. Orca-installed Claude Code (no ~/.local/bin/claude symlink; inside ~/Library/Application Support/orca/agent-runtimes/claude/2.1.340/claude)
        let orcaClaude = home.appendingPathComponent("Library/Application Support/orca/agent-runtimes/claude/2.1.340/claude")
        try writeExecutableMachOStub(at: orcaClaude)

        // 2. Symlinked Codex CLI (~/.local/bin/codex -> ~/.codex/packages/standalone/releases/0.174.0/bin/codex)
        let codexReal = home.appendingPathComponent(".codex/packages/standalone/releases/0.174.0/bin/codex")
        try writeExecutableMachOStub(at: codexReal)
        let codexLink = home.appendingPathComponent(".local/bin/codex")
        try FileManager.default.createDirectory(at: codexLink.deletingLastPathComponent(), withIntermediateDirectories: true)
        try FileManager.default.createSymbolicLink(at: codexLink, withDestinationURL: codexReal)

        // 3. Antigravity CLI with both agy and antigravity-hans
        let agyBin = home.appendingPathComponent(".local/bin/agy")
        let hansBin = extraSearchBin.appendingPathComponent("antigravity-hans")
        try writeExecutableMachOStub(at: agyBin)
        try writeExecutableMachOStub(at: hansBin)

        // 4. Gemini CLI as node wrapper script
        let geminiBin = home.appendingPathComponent(".local/bin/gemini")
        try writeExecutableScript(at: geminiBin, content: "#!/usr/bin/env node\nconsole.log('gemini');\n")

        let discovered = CLIToolDiscovery.discoverInstalledTools(
            homeDirectory: home.path,
            searchPaths: [extraSearchBin.path]
        )

        #expect(discovered.count == CLIToolDiscovery.presets.count)

        let installed = discovered.filter(\.isInstalled)
        let uninstalled = discovered.filter { !$0.isInstalled }
        #expect(installed.map(\.id) == ["claude-code", "codex-cli", "antigravity-cli", "gemini-cli"])
        // Installed tools sorted before uninstalled tools
        #expect(discovered.prefix(installed.count).allSatisfy { $0.isInstalled })
        #expect(discovered.suffix(uninstalled.count).allSatisfy { !$0.isInstalled })

        // Verify Claude (Orca runtime auto-discovered)
        let claude = try #require(installed.first { $0.id == "claude-code" })
        #expect(claude.primaryPath == AppPathMatcher.normalizePath(orcaClaude.path))
        #expect(claude.binaryKind == .nativeMachO)
        #expect(claude.matchedProcessNames == ["claude"])
        #expect(claude.extraPaths.contains { $0.hasSuffix("/Library/Application Support/orca/agent-runtimes/claude") })
        #expect(claude.warningMessage == nil)

        // Verify Codex (symlink + releases container + canonical realpath)
        let codex = try #require(installed.first { $0.id == "codex-cli" })
        #expect(codex.primaryPath == AppPathMatcher.normalizePath(codexLink.path))
        #expect(codex.binaryKind == .nativeMachO)
        #expect(codex.matchedProcessNames == ["codex"])
        #expect(codex.extraPaths.contains { $0.hasSuffix("/.codex/packages/standalone/releases/0.174.0/bin/codex") })
        #expect(codex.extraPaths.contains { $0.hasSuffix("/.codex/packages/standalone/releases") })

        // Verify Antigravity (agy + antigravity-hans)
        let antigravity = try #require(installed.first { $0.id == "antigravity-cli" })
        #expect(antigravity.primaryPath == AppPathMatcher.normalizePath(agyBin.path))
        #expect(antigravity.extraPaths.contains(AppPathMatcher.normalizePath(hansBin.path)))
        #expect(antigravity.matchedProcessNames == ["agy", "antigravity-hans"])

        // Verify Gemini (node script wrapper warning & generic interpreter excluded)
        let gemini = try #require(installed.first { $0.id == "gemini-cli" })
        #expect(gemini.binaryKind == .script(interpreter: "node"))
        #expect(gemini.matchedProcessNames == ["gemini"])
        #expect(!gemini.matchedProcessNames.contains("node"))
        #expect(gemini.warningMessage?.contains("node") == true)

        // Verify ManagedApp conversion
        let codexApp = try #require(codex.toManagedApp(enabled: true))
        #expect(codexApp.bundleID == "cli:codex-cli")
        #expect(codexApp.isCLITool)
    }

    // MARK: - 4. CLIToolDiscovery.resolveCustomCommand

    @Test("resolveCustomCommand handles search path lookup, tilde expansion, Cellar containers, protected paths, and errors")
    func resolveCustomCommandBehavior() throws {
        let sandbox = try makeSandbox()
        defer { try? FileManager.default.removeItem(at: sandbox) }

        let home = sandbox.appendingPathComponent("home", isDirectory: true)
        let searchBin = sandbox.appendingPathComponent("homebrew/bin", isDirectory: true)
        let cellarBin = sandbox.appendingPathComponent("homebrew/Cellar/mytool/1.2.3/bin/mytool")
        try FileManager.default.createDirectory(at: home, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: searchBin, withIntermediateDirectories: true)
        try writeExecutableMachOStub(at: cellarBin)

        let cellarLink = searchBin.appendingPathComponent("mytool")
        try FileManager.default.createSymbolicLink(at: cellarLink, withDestinationURL: cellarBin)

        // Search by bare command name
        let byName = CLIToolDiscovery.resolveCustomCommand(
            "mytool",
            customName: "My Custom Tool",
            homeDirectory: home.path,
            searchPaths: [searchBin.path]
        )
        guard case .success(let tool) = byName else {
            Issue.record("Expected resolveCustomCommand('mytool') to succeed, got \(byName)")
            return
        }
        #expect(tool.displayName == "My Custom Tool")
        #expect(tool.primaryPath == AppPathMatcher.normalizePath(cellarLink.path))
        #expect(tool.extraPaths.contains { $0.hasSuffix("/homebrew/Cellar/mytool/1.2.3/bin/mytool") })
        #expect(tool.extraPaths.contains { $0.hasSuffix("/homebrew/Cellar/mytool") })
        #expect(tool.matchedProcessNames == ["mytool"])

        // Tilde expansion
        let homeTool = home.appendingPathComponent(".local/bin/tilde-cli")
        try writeExecutableMachOStub(at: homeTool)
        let byTilde = CLIToolDiscovery.resolveCustomCommand(
            "~/.local/bin/tilde-cli",
            homeDirectory: home.path
        )
        guard case .success(let tildeResolved) = byTilde else {
            Issue.record("Expected tilde expansion to succeed, got \(byTilde)")
            return
        }
        #expect(tildeResolved.primaryPath == AppPathMatcher.normalizePath(homeTool.path))
        #expect(tildeResolved.matchedProcessNames == ["tilde-cli"])

        // Protected paths rejected (system binary, container dir, Clash app)
        let systemCurl = CLIToolDiscovery.resolveCustomCommand("curl", homeDirectory: home.path, searchPaths: ["/usr/bin"])
        #expect(systemCurl == .failure(.protectedPath("/usr/bin/curl")))

        let containerDir = CLIToolDiscovery.resolveCustomCommand("~/.local/bin", homeDirectory: home.path)
        #expect(containerDir == .failure(.protectedPath(AppPathMatcher.normalizePath(home.appendingPathComponent(".local/bin").path))))

        let clashBin = CLIToolDiscovery.resolveCustomCommand("/Applications/FlClash.app", homeDirectory: home.path)
        #expect(clashBin == .failure(.protectedPath("/Applications/FlClash.app")))

        // Nonexistent command & non-executable file errors
        let missing = CLIToolDiscovery.resolveCustomCommand("definitely-does-not-exist-xyz", homeDirectory: home.path, searchPaths: [searchBin.path])
        #expect(missing == .failure(.notFound("definitely-does-not-exist-xyz")))

        let nonExec = home.appendingPathComponent("plain-file")
        try Data("hello".utf8).write(to: nonExec)
        try FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: nonExec.path)
        let notExecResult = CLIToolDiscovery.resolveCustomCommand(nonExec.path, homeDirectory: home.path)
        #expect(notExecResult == .failure(.notExecutable(AppPathMatcher.normalizePath(nonExec.path))))

        #expect(CLIToolDiscovery.resolveCustomCommand("   ", homeDirectory: home.path) == .failure(.emptyInput))
    }

    // MARK: - 5. End-to-End Parity: RuleGenerator, GuardianConfigGenerator, TrafficCollector, BypassInspector

    @Test("End-to-end parity across RuleGenerator, GuardianConfigGenerator, TrafficCollector, and BypassInspector for CLI tools")
    func endToEndParityForCLITools() async throws {
        let claude = ManagedApp(
            id: "cli-claude",
            name: "Claude Code",
            bundleID: "cli:claude-code",
            bundlePath: "/usr/local/bin/claude",
            extraPaths: ["/Users/admin/.local/share/claude/versions"],
            enabled: true
        )
        let codex = ManagedApp(
            id: "cli-codex",
            name: "Codex CLI",
            bundleID: "cli:codex-cli",
            bundlePath: "/Users/admin/.local/bin/codex",
            extraPaths: [
                "/Users/admin/.codex/packages/standalone/releases/0.174.0-aarch64-apple-darwin/bin/codex",
                "/Users/admin/.codex/packages/standalone/releases"
            ],
            enabled: true
        )
        let antigravity = ManagedApp(
            id: "cli-agy",
            name: "Antigravity CLI",
            bundleID: "cli:antigravity-cli",
            bundlePath: "/Users/admin/.local/bin/agy",
            extraPaths: ["/usr/local/bin/antigravity-hans"],
            enabled: true
        )
        let apps = [claude, codex, antigravity]

        // 1. RuleGenerator parity
        let rulesResult = RuleGenerator.generate(apps: apps, masterEnabled: true, blockAllManaged: false)
        #expect(rulesResult.managedRules.contains("PROCESS-PATH-REGEX,^/usr/local/bin/claude(/|$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-PATH-REGEX,^/Users/admin/\\.local/share/claude/versions(/|$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-NAME-REGEX,^claude( |$)"))
        #expect(!rulesResult.managedRules.contains { $0.contains("PROCESS-NAME-REGEX,^versions(") })

        #expect(rulesResult.managedRules.contains("PROCESS-PATH-REGEX,^/Users/admin/\\.codex/packages/standalone/releases(/|$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-NAME-REGEX,^codex( |$)"))
        #expect(!rulesResult.managedRules.contains { $0.contains("PROCESS-NAME-REGEX,^releases(") })

        #expect(rulesResult.managedRules.contains("PROCESS-PATH-REGEX,^/Users/admin/\\.local/bin/agy(/|$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-PATH-REGEX,^/usr/local/bin/antigravity-hans(/|$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-NAME-REGEX,^agy( |$)"))
        #expect(rulesResult.managedRules.contains("PROCESS-NAME-REGEX,^antigravity-hans( |$)"))

        // 2. GuardianConfigGenerator parity (K1 rules identical for managed apps)
        let guardianConfig = GuardianConfig(
            masterEnabled: true,
            allowLAN: false,
            apps: apps.map { GuardianAppEntry(from: $0) },
            vpnHealthy: false,
            clashAPIURL: "http://127.0.0.1:9090",
            expectedRuleProvidersHealthy: false
        )
        let guardianYAML = GuardianConfigGenerator.generateManagedAppsRulesYAML(config: guardianConfig)
        for rule in rulesResult.managedRules {
            #expect(guardianYAML.contains(rule), "Guardian YAML missing rule: \(rule)")
        }
        #expect(!guardianYAML.contains("PROCESS-NAME-REGEX,^versions("))
        #expect(!guardianYAML.contains("PROCESS-NAME-REGEX,^releases("))

        // 3. TrafficCollector.matchApp parity (by resolved realpath, container subpath, and multi-name fallback)
        #expect(TrafficCollector.matchApp(
            processPath: "/Users/admin/.local/share/claude/versions/2.1.340",
            processName: "2.1.340",
            apps: apps
        )?.id == claude.id)

        #expect(TrafficCollector.matchApp(
            processPath: "/Users/admin/.codex/packages/standalone/releases/0.180.0/bin/codex",
            processName: "codex",
            apps: apps
        )?.id == codex.id)

        #expect(TrafficCollector.matchApp(
            processPath: "",
            processName: "antigravity-hans",
            apps: apps
        )?.id == antigravity.id)

        #expect(TrafficCollector.matchApp(
            processPath: "",
            processName: "agy",
            apps: apps
        )?.id == antigravity.id)

        // 4. BypassInspector.scan parity (detects CLI direct sockets via path AND lsof 9-char command truncation)
        let sampleLsof = """
        COMMAND     PID   USER   FD   TYPE DEVICE SIZE/OFF NODE NAME
        claude     5001  admin   10u  IPv4 0x1111      0t0  TCP 192.168.1.50:51001->104.18.0.1:443 (ESTABLISHED)
        antigravi  5002  admin   11u  IPv4 0x2222      0t0  TCP 192.168.1.50:51002->34.117.59.81:443 (ESTABLISHED)
        codex      5003  admin   12u  IPv4 0x3333      0t0  TCP 192.168.1.50:51003->172.64.155.209:443 (ESTABLISHED)
        """
        let inspector = BypassInspector(
            alertCooldownSeconds: 300,
            lsofRunner: { sampleLsof },
            processPathResolver: { pid in
                switch pid {
                case 5001: return "/Users/admin/.local/share/claude/versions/2.1.340"
                case 5002: return nil // force command-name fallback with 9-char truncated "antigravi"
                case 5003: return "/Users/admin/.codex/packages/standalone/releases/0.180.0/bin/codex"
                default: return nil
                }
            },
            activeTUNIPsProvider: { _ in [] }
        )

        let scanResult = await inspector.scan(apps: apps, now: Date(timeIntervalSince1970: 1_765_090_000))
        #expect(scanResult.findings.count == 3)
        let matchedIDs = Set(scanResult.findings.map(\.appID))
        #expect(matchedIDs == [claude.id, codex.id, antigravity.id])
        #expect(scanResult.emittedAlerts.count == 3)
    }
}
