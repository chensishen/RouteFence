import Foundation

/// 运行路径检测：区分 `/Applications`、`dist/`、DMG `/Volumes`、App Translocation
public enum AppBundleLocation: Equatable, Sendable {
    case applications
    case distOrDevelopment
    case diskImage
    case appTranslocation
    case other
}

public struct AppBundleEnvironment: Equatable, Sendable {
    public let bundlePath: String
    public let location: AppBundleLocation

    public init(bundlePath: String = Bundle.main.bundlePath) {
        self.bundlePath = AppPathMatcher.normalizePath(bundlePath)
        self.location = Self.classify(path: self.bundlePath)
    }

    public static func classify(path: String) -> AppBundleLocation {
        let normalized = AppPathMatcher.normalizePath(path)
        if normalized.contains("/AppTranslocation/") {
            return .appTranslocation
        }
        if normalized.hasPrefix("/Volumes/") {
            return .diskImage
        }
        if normalized.hasPrefix("/Applications/") || normalized.hasPrefix(NSHomeDirectory() + "/Applications/") {
            return .applications
        }
        if normalized.contains("/dist/") || normalized.contains("/.build/") {
            return .distOrDevelopment
        }
        return .other
    }

    /// 仅 DMG 与 App Translocation 下提示移入「应用程序」，且仅限制「开机自动启动」（R8）
    public var requiresRelocationToApplications: Bool {
        location == .diskImage || location == .appTranslocation
    }

    public var relocationBannerMessage: String? {
        switch location {
        case .diskImage:
            return "当前正从磁盘映像（DMG）运行 RouteFence，建议拖入「应用程序」以启用开机自动启动。"
        case .appTranslocation:
            return "当前处于系统安全随机路径（App Translocation），请移入「应用程序」以启用开机自动启动。"
        default:
            return nil
        }
    }

    public var bundledDaemonURL: URL? {
        let candidate = URL(fileURLWithPath: bundlePath)
            .appendingPathComponent("Contents/Helpers/RouteGuardDaemon")
        return FileManager.default.fileExists(atPath: candidate.path) ? candidate : nil
    }

    public var bundledMihomoURL: URL? {
        let candidate = URL(fileURLWithPath: bundlePath)
            .appendingPathComponent("Contents/Helpers/mihomo")
        return FileManager.default.fileExists(atPath: candidate.path) ? candidate : nil
    }

    public var bundledEgressProbeURL: URL? {
        let helper = URL(fileURLWithPath: bundlePath)
            .appendingPathComponent("Contents/Helpers/EgressProbe")
        if FileManager.default.fileExists(atPath: helper.path) {
            return helper
        }
        let sibling = URL(fileURLWithPath: bundlePath)
            .deletingLastPathComponent()
            .appendingPathComponent("EgressProbe")
        return FileManager.default.fileExists(atPath: sibling.path) ? sibling : nil
    }
}
