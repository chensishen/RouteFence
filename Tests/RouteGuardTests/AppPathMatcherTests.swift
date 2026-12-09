import Foundation
import Testing
@testable import RouteGuardCore

@Suite("AppPathMatcher Tests")
struct AppPathMatcherTests {
    @Test("Matches .app bundle path and nested Helper child processes")
    func bundleAndHelperMatching() {
        let bundle = "/Applications/Google Chrome.app"
        let mainBin = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
        let helperBin = "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Versions/120/Helpers/Google Chrome Helper (Renderer).app/Contents/MacOS/Google Chrome Helper (Renderer)"

        #expect(AppPathMatcher.matches(processPath: bundle, targetPath: bundle))
        #expect(AppPathMatcher.matches(processPath: mainBin, targetPath: bundle))
        #expect(AppPathMatcher.matches(processPath: helperBin, targetPath: bundle))
    }

    @Test("Prevents prefix boundary false positive (/App.app must NOT match /App.app2)")
    func prefixBoundaryIsolation() {
        let target = "/Applications/App.app"
        #expect(!AppPathMatcher.matches(processPath: "/Applications/App.app2", targetPath: target))
        #expect(!AppPathMatcher.matches(processPath: "/Applications/App.app2/Contents/MacOS/App", targetPath: target))
        #expect(!AppPathMatcher.matches(processPath: "/Applications/App.app.backup/Contents/MacOS/App", targetPath: target))
        #expect(AppPathMatcher.matches(processPath: "/Applications/App.app/Contents/MacOS/App", targetPath: target))
    }

    @Test("Matches ManagedApp via bundlePath and extraPaths")
    func extraPathsMatching() {
        let app = ManagedApp(
            name: "VS Code",
            bundleID: "com.microsoft.VSCode",
            bundlePath: "/Applications/Visual Studio Code.app/",
            extraPaths: ["/opt/homebrew/bin/code-tunnel", "/Users/admin/.vscode/cli/helper"]
        )

        #expect(AppPathMatcher.matches(processPath: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron", app: app))
        #expect(AppPathMatcher.matches(processPath: "/opt/homebrew/bin/code-tunnel", app: app))
        #expect(AppPathMatcher.matches(processPath: "/Users/admin/.vscode/cli/helper/bin/runner", app: app))
        #expect(!AppPathMatcher.matches(processPath: "/opt/homebrew/bin/code-tunnel-2", app: app))
        #expect(!AppPathMatcher.matches(processPath: "/Applications/Safari.app/Contents/MacOS/Safari", app: app))
    }

    @Test("Rejects protected system and Clash/RouteGuard paths while allowing user apps")
    func protectedSystemAndClashPaths() {
        let protected = [
            "/",
            "",
            "/System",
            "/System/Library/CoreServices/Finder.app",
            "/usr",
            "/usr/bin/curl",
            "/usr/sbin/mDNSResponder",
            "/usr/lib/libSystem.B.dylib",
            "/usr/libexec/xpcproxy",
            "/usr/share/misc/magic",
            "/usr/standalone/firmware",
            "/usr/local",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/opt",
            "/opt/homebrew",
            "/opt/homebrew/bin",
            "/opt/homebrew/sbin",
            "/Users",
            "/tmp",
            "/var",
            NSHomeDirectory(),
            NSHomeDirectory() + "/.local",
            NSHomeDirectory() + "/.local/bin",
            NSHomeDirectory() + "/bin",
            "/bin/zsh",
            "/sbin/route",
            "/Library/Apple/System/Library/CoreServices/XProtect.app",
            "/Library/PrivilegedHelperTools/clash-verge-service",
            "/Applications/FlClash.app",
            "/Applications/Clash Verge.app",
            "/Applications/Clash Verge Rev.app",
            "/Applications/RouteGuard.app",
            "/Applications/RouteFence.app",
            "/Users/admin/bin/verge-mihomo"
        ]

        for path in protected {
            #expect(AppPathMatcher.isProtectedSystemOrClashPath(path), "Expected protected path: \(path)")
        }

        let allowed = [
            "/Applications/Google Chrome.app",
            "/Applications/Telegram.app",
            "/Applications/Discord.app",
            "/opt/homebrew/bin/my-proxy-tool",
            "/opt/homebrew/bin/codex",
            "/usr/local/bin/claude",
            "/usr/local/bin/antigravity-hans",
            NSHomeDirectory() + "/.local/bin/agy"
        ]
        for path in allowed {
            #expect(!AppPathMatcher.isProtectedSystemOrClashPath(path), "Expected allowed user path: \(path)")
        }
    }

    @Test("Extracts deterministic processNamePrefix for .app bundles and standalone executables")
    func processNamePrefixExtraction() {
        #expect(AppPathMatcher.processNamePrefix(bundlePath: "/Applications/Google Chrome.app", appName: "Chrome") == "Google Chrome")
        #expect(AppPathMatcher.processNamePrefix(bundlePath: "/Applications/Telegram.app/", appName: nil) == "Telegram")
        #expect(AppPathMatcher.processNamePrefix(bundlePath: "/opt/tools/my-cli", appName: "MyCLI") == "MyCLI")
        #expect(AppPathMatcher.processNamePrefix(bundlePath: "/opt/tools/my-cli", appName: nil) == "my-cli")
    }

    @Test("processNamePrefixes preserves .app behavior and extracts safe multi-name prefixes for CLI tools")
    func multiProcessNamePrefixesForCLI() throws {
        // .app behavior unchanged
        #expect(AppPathMatcher.processNamePrefixes(bundlePath: "/Applications/Google Chrome.app", extraPaths: ["/opt/homebrew/bin/chromedriver"], appName: "Chrome") == ["Google Chrome"])

        // Claude Code with versioned binary + symlink + container dir
        let tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("routeguard-apm-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tempDir) }

        let versionsDir = tempDir.appendingPathComponent(".local/share/claude/versions", isDirectory: true)
        let localBinDir = tempDir.appendingPathComponent(".local/bin", isDirectory: true)
        try FileManager.default.createDirectory(at: versionsDir, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: localBinDir, withIntermediateDirectories: true)

        let versionedBin = versionsDir.appendingPathComponent("2.1.340")
        try Data([0xCF, 0xFA, 0xED, 0xFE]).write(to: versionedBin)
        let claudeSymlink = localBinDir.appendingPathComponent("claude")
        try FileManager.default.createSymbolicLink(at: claudeSymlink, withDestinationURL: versionedBin)

        #expect(AppPathMatcher.processNamePrefixes(
            bundlePath: claudeSymlink.path,
            extraPaths: [versionedBin.path, versionsDir.path],
            appName: "Claude Code"
        ) == ["claude"])

        // Codex CLI with releases dir -> only ["codex"], never "releases" or semver
        #expect(AppPathMatcher.processNamePrefixes(
            bundlePath: "/Users/admin/.local/bin/codex",
            extraPaths: [
                "/Users/admin/.codex/packages/standalone/releases/0.174.0-aarch64-apple-darwin/bin/codex",
                "/Users/admin/.codex/packages/standalone/releases"
            ],
            appName: "Codex CLI"
        ) == ["codex"])

        // Antigravity CLI with multiple binaries
        #expect(AppPathMatcher.processNamePrefixes(
            bundlePath: "/Users/admin/.local/bin/agy",
            extraPaths: ["/usr/local/bin/antigravity-hans", "/Users/admin/.antigravity/bin"],
            appName: "Antigravity CLI"
        ) == ["agy", "antigravity-hans"])

        // Generic interpreters and container directories are excluded
        for interp in ["node", "nodejs", "python", "python3", "python3.13", "sh", "bash", "zsh", "env", "ruby", "perl", "java", "bun", "deno", "uv", "npx", "npm", "pnpm", "yarn"] {
            #expect(AppPathMatcher.isGenericInterpreterName(interp))
        }
        for dirName in ["bin", "sbin", "lib", "libexec", "versions", "releases", "packages", "standalone", "agent-runtimes", "node_modules"] {
            #expect(AppPathMatcher.isGenericContainerDirectoryName(dirName))
        }
        #expect(AppPathMatcher.processNamePrefixes(
            bundlePath: "/opt/homebrew/bin/node",
            extraPaths: ["/usr/local/bin/python3"],
            appName: "Node Script"
        ).isEmpty)
    }
}
