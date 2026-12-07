import AppKit
import Foundation
import SwiftUI

/// Custom PNG icon assets bundled under `Contents/Resources/Icons/` (or `<cwd>/Assets/Icons/` in local dev).
public enum RouteFenceIconAsset: String, CaseIterable, Sendable {
    case appIcon = "AppIcon"
    case brand = "icon-brand"
    case tabApps = "icon-tab-apps"
    case tabStats = "icon-tab-stats"
    case tabDiagnostics = "icon-tab-diagnostics"
    case tabSettings = "icon-tab-settings"
    case emptyFence = "icon-empty-fence"
    case egressProbe = "icon-egress-probe"
    case guardian = "icon-guardian"
}

public extension MainTab {
    var iconAsset: RouteFenceIconAsset {
        switch self {
        case .apps: return .tabApps
        case .stats: return .tabStats
        case .diagnostics: return .tabDiagnostics
        case .settings: return .tabSettings
        }
    }
}

/// Thread-safe `@MainActor` cached loader for RouteFence custom PNG icon assets.
@MainActor
public enum RouteFenceIconLoader {
    private static var cache: [RouteFenceIconAsset: NSImage] = [:]
    private static var missingAssets: Set<RouteFenceIconAsset> = []

    public static func image(for asset: RouteFenceIconAsset) -> NSImage? {
        if let cached = cache[asset] {
            return cached
        }
        if missingAssets.contains(asset) {
            return nil
        }

        for url in candidateURLs(for: asset) {
            if FileManager.default.fileExists(atPath: url.path),
               let image = NSImage(contentsOf: url) {
                cache[asset] = image
                return image
            }
        }

        // Reuse the bundled AppIcon for the brand mark when a separate icon-brand.png is not provided
        if asset == .brand, let appIconImage = image(for: .appIcon) {
            cache[asset] = appIconImage
            return appIconImage
        }

        missingAssets.insert(asset)
        return nil
    }

    private static func candidateURLs(for asset: RouteFenceIconAsset) -> [URL] {
        var urls: [URL] = []

        if let resourceURL = Bundle.main.url(forResource: asset.rawValue, withExtension: "png", subdirectory: "Icons") {
            urls.append(resourceURL)
        }
        if let rootResourceURL = Bundle.main.url(forResource: asset.rawValue, withExtension: "png") {
            urls.append(rootResourceURL)
        }

        let devURL = URL(fileURLWithPath: FileManager.default.currentDirectoryPath, isDirectory: true)
            .appendingPathComponent("Assets/Icons/\(asset.rawValue).png", isDirectory: false)
        urls.append(devURL)

        return urls
    }
}

/// Renders a custom RouteFence PNG icon asset when available, falling back seamlessly to an SF Symbol.
public struct RouteFenceIconView: View {
    public let asset: RouteFenceIconAsset
    public let fallbackSystemName: String
    public let size: CGFloat
    public var tint: Color?
    public var cornerRadius: CGFloat

    public init(
        asset: RouteFenceIconAsset,
        fallbackSystemName: String,
        size: CGFloat,
        tint: Color? = nil,
        cornerRadius: CGFloat = 0
    ) {
        self.asset = asset
        self.fallbackSystemName = fallbackSystemName
        self.size = size
        self.tint = tint
        self.cornerRadius = cornerRadius
    }

    public var body: some View {
        if let nsImage = RouteFenceIconLoader.image(for: asset) {
            let base = Image(nsImage: nsImage)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size, height: size)

            if cornerRadius > 0 {
                base.clipShape(RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
            } else {
                base
            }
        } else {
            let symbol = Image(systemName: fallbackSystemName)
                .font(.system(size: max(10, size * 0.70), weight: .semibold))
                .frame(width: size, height: size)

            if let tint {
                symbol.foregroundStyle(tint)
            } else {
                symbol
            }
        }
    }
}
