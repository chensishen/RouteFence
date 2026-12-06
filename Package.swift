// swift-tools-version: 6.0
import Foundation
import PackageDescription

var testSwiftSettings: [SwiftSetting] = []
let cltTestingPluginPath = "/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing"
if FileManager.default.fileExists(atPath: cltTestingPluginPath) {
    testSwiftSettings.append(.unsafeFlags(["-plugin-path", cltTestingPluginPath]))
}

let package = Package(
    name: "RouteGuard",
    platforms: [
        .macOS(.v14)
    ],
    products: [
        .library(name: "RouteGuardCore", targets: ["RouteGuardCore"]),
        .executable(name: "RouteGuard", targets: ["RouteGuard"]),
        .executable(name: "RouteGuardDaemon", targets: ["RouteGuardDaemon"]),
        .executable(name: "EgressProbe", targets: ["EgressProbe"])
    ],
    targets: [
        .target(
            name: "RouteGuardCore",
            dependencies: [],
            linkerSettings: [
                .linkedLibrary("sqlite3"),
                .linkedFramework("Security")
            ]
        ),
        .executableTarget(
            name: "RouteGuard",
            dependencies: ["RouteGuardCore"]
        ),
        .executableTarget(
            name: "RouteGuardDaemon",
            dependencies: ["RouteGuardCore"]
        ),
        .executableTarget(
            name: "EgressProbe",
            dependencies: []
        ),
        .testTarget(
            name: "RouteGuardTests",
            dependencies: ["RouteGuardCore"],
            swiftSettings: testSwiftSettings
        )
    ]
)
