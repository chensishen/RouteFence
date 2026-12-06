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
            "/usr/sbin/mDNSResponder",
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
            "/opt/homebrew/bin/my-proxy-tool"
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
}
