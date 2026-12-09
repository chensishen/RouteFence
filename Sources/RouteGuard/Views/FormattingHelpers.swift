import AppKit
import Foundation
import os
import RouteGuardCore
import SwiftUI

/// 显式别名到 `SwiftUI.State<Value>` 属性包装器，兼容 macOS 27 CommandLineTools（避免缺失 SwiftUIMacros 插件导致 `@State` 宏展开失败）。
public typealias ViewState<Value> = SwiftUI.State<Value>

public enum RouteFenceFormatters {
    private struct FormatterCache: @unchecked Sendable {
        let byteFormatter: ByteCountFormatter
        let shortDateTimeFormatter: DateFormatter
        let hourLabelFormatter: DateFormatter

        init() {
            let bf = ByteCountFormatter()
            bf.countStyle = .binary
            bf.allowedUnits = [.useBytes, .useKB, .useMB, .useGB, .useTB]
            self.byteFormatter = bf

            let dt = DateFormatter()
            dt.locale = Locale(identifier: "zh_CN")
            dt.dateFormat = "MM-dd HH:mm:ss"
            self.shortDateTimeFormatter = dt

            let hl = DateFormatter()
            hl.dateFormat = "HH:00"
            self.hourLabelFormatter = hl
        }
    }

    private static let cacheLock = OSAllocatedUnfairLock(initialState: FormatterCache())

    public static func bytes(_ count: Int64) -> String {
        let clamped = max(0, count)
        return cacheLock.withLock { $0.byteFormatter.string(fromByteCount: clamped) }
    }

    public static func shortDateTime(_ date: Date) -> String {
        cacheLock.withLock { $0.shortDateTimeFormatter.string(from: date) }
    }

    public static func hourLabel(_ timestamp: Int64) -> String {
        let date = Date(timeIntervalSince1970: TimeInterval(timestamp))
        return cacheLock.withLock { $0.hourLabelFormatter.string(from: date) }
    }

    public static func shortDayLabel(_ day: String) -> String {
        if day.count >= 10 {
            return String(day.suffix(5))
        }
        return day
    }

    public static func percentage(_ numerator: Int64, of denominator: Int64) -> String {
        guard denominator > 0 else { return "—" }
        let ratio = min(1.0, max(0.0, Double(numerator) / Double(denominator)))
        return String(format: "%.1f%%", ratio * 100.0)
    }
}

public extension AccessMode {
    var shortDisplayName: String {
        switch self {
        case .flClashController: return "FlClash"
        case .vergeController: return "Clash Verge Rev"
        case .standaloneCore: return "独立 Mihomo"
        }
    }
}

public extension StatusLightColor {
    var swiftUIColor: Color {
        switch self {
        case .green: return .green
        case .purple: return .purple
        case .yellow: return .orange
        case .red: return .red
        }
    }

    var menuBarSymbolName: String {
        switch self {
        case .green: return "checkmark.shield"
        case .purple: return "lock.shield"
        case .yellow: return "exclamationmark.shield"
        case .red: return "xmark.shield"
        }
    }
}

public extension AppProtectionBadge {
    var badgeColor: Color {
        switch self {
        case .routed: return .green
        case .fencedBlocked: return .purple
        case .outsideFence: return .secondary
        case .lineAnomaly: return .orange
        }
    }

    var systemImage: String {
        switch self {
        case .routed: return "checkmark.shield.fill"
        case .fencedBlocked: return "lock.shield.fill"
        case .outsideFence: return "minus.circle"
        case .lineAnomaly: return "exclamationmark.triangle.fill"
        }
    }
}

public extension GuardianState {
    var displayName: String {
        switch self {
        case .paused: return "已暂停（paused）"
        case .yieldedToVPN: return "已让权至 VPN（yieldedToVPN）"
        case .blocking: return "正在封闭围栏（blocking）"
        }
    }

    var color: Color {
        switch self {
        case .paused: return .secondary
        case .yieldedToVPN: return .green
        case .blocking: return .purple
        }
    }
}

public struct AppBadgePill: View {
    public let badge: AppProtectionBadge
    public var compact: Bool = false

    public var body: some View {
        HStack(spacing: 4) {
            Image(systemName: badge.systemImage)
                .font(.system(size: compact ? 9 : 10, weight: .semibold))
            Text(badge.rawValue)
                .font(.system(size: compact ? 10 : 11, weight: .semibold))
        }
        .padding(.horizontal, compact ? 6 : 8)
        .padding(.vertical, compact ? 2 : 3)
        .foregroundStyle(badge.badgeColor)
        .background(badge.badgeColor.opacity(0.14), in: Capsule())
        .overlay(
            Capsule()
                .strokeBorder(badge.badgeColor.opacity(0.24), lineWidth: 0.5)
        )
    }
}

public struct CLIToolTagPill: View {
    public init() {}

    public var body: some View {
        Text("CLI")
            .font(.system(size: 9.5, weight: .semibold))
            .padding(.horizontal, 5.5)
            .padding(.vertical, 1.5)
            .foregroundStyle(Color.blue)
            .background(Color.blue.opacity(0.13), in: Capsule())
            .overlay(
                Capsule()
                    .strokeBorder(Color.blue.opacity(0.24), lineWidth: 0.5)
            )
    }
}

public struct AppIconView: View {
    public let bundlePath: String
    public var size: CGFloat = 28

    @MainActor
    private static let iconCache: NSCache<NSString, NSImage> = {
        let cache = NSCache<NSString, NSImage>()
        cache.countLimit = 128
        return cache
    }()

    @MainActor
    private static func cachedIcon(for path: String) -> NSImage {
        let key = path as NSString
        if let cached = iconCache.object(forKey: key) {
            return cached
        }
        let icon = NSWorkspace.shared.icon(forFile: path)
        iconCache.setObject(icon, forKey: key)
        return icon
    }

    private var isCLIToolPath: Bool {
        !bundlePath.lowercased().hasSuffix(".app")
    }

    public var body: some View {
        if isCLIToolPath {
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.22, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color.blue, Color.indigo],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: size * 0.22, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.22), lineWidth: 0.5)
                    )

                Image(systemName: "terminal.fill")
                    .font(.system(size: max(10, size * 0.48), weight: .semibold))
                    .foregroundStyle(.white)
            }
            .frame(width: size, height: size)
            .shadow(color: Color.blue.opacity(0.22), radius: 2.5, x: 0, y: 1)
        } else {
            Image(nsImage: Self.cachedIcon(for: bundlePath))
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size, height: size)
                .clipShape(RoundedRectangle(cornerRadius: size * 0.22, style: .continuous))
                .shadow(color: .black.opacity(0.12), radius: 2, x: 0, y: 1)
        }
    }
}

/// K5 / v1.4 专属代理叶子出站选择器（在 SettingsView 与 OnboardingWizardView 共享）：
/// 支持 WireGuard / VLESS / VMess / Shadowsocks / Trojan / Hysteria2 / TUIC / SOCKS5 等任意非策略组代理叶子节点；
/// 策略组与内建伪出站（DIRECT / REJECT / PASS / COMPATIBLE）一律标红说明并禁止选作有效出站。
public struct WireGuardOutboundPickerSection: View {
    @Binding public var outboundName: String
    public let proxies: [ClashProxyInfo]
    public let proxiesMap: [String: ClashProxyInfo]
    public let isRefreshing: Bool
    public let onRefresh: () -> Void
    public let onSelectValid: (String) -> Void

    @ViewState private var rejectedWarning: String?

    public var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                TextField("输入或从下方选择独立代理叶子出站名（如 WireGuard / VLESS / Trojan 等）", text: $outboundName)
                    .textFieldStyle(.roundedBorder)

                Button {
                    onRefresh()
                } label: {
                    if isRefreshing {
                        ProgressView()
                            .controlSize(.small)
                            .frame(width: 16, height: 16)
                    } else {
                        Label("刷新出站", systemImage: "arrow.clockwise")
                    }
                }
                .disabled(isRefreshing)
            }

            outboundValidationBadge

            if let rejectedWarning {
                HStack(spacing: 6) {
                    Image(systemName: "hand.raised.fill")
                        .foregroundStyle(.red)
                    Text(rejectedWarning)
                        .font(.caption)
                        .foregroundStyle(.red)
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color.red.opacity(0.1), in: RoundedRectangle(cornerRadius: 6))
            }

            if proxies.isEmpty {
                Text("尚未从 Clash 控制口获取到代理列表（请确认 FlClash / Clash Verge Rev 正在运行后点击「刷新出站」或上方「自动读取客户端配置」）。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                VStack(alignment: .leading, spacing: 4) {
                    HStack {
                        Text("检测到的出站节点（绿色独立代理节点均可选，红色策略组 / 内建直连阻断节点禁止使用）")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                        Spacer()
                        let validCount = proxies.filter(\.isSelectableProxyLeaf).count
                        Text("可选代理节点：\(validCount) / 共 \(proxies.count)")
                            .font(.caption)
                            .foregroundStyle(validCount > 0 ? .green : .red)
                    }

                    ScrollView {
                        LazyVStack(spacing: 4) {
                            ForEach(proxies, id: \.name) { proxy in
                                proxyRow(proxy)
                            }
                        }
                        .padding(6)
                    }
                    .frame(minHeight: 120, maxHeight: 210)
                    .background(
                        Color(nsColor: .textBackgroundColor).opacity(0.55),
                        in: RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                            .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
                    )
                }
            }
        }
    }

    @ViewBuilder
    private var outboundValidationBadge: some View {
        let status = ClashRuleValidator.validateOutboundSafety(outboundName: outboundName, proxies: proxiesMap)
        let color: Color = {
            switch status {
            case .validProxyLeaf: return .green
            case .notConfigured: return .orange
            case .missing: return proxiesMap.isEmpty ? .secondary : .red
            case .strategyGroup, .builtInNonProxy: return .red
            }
        }()
        let icon: String = {
            switch status {
            case .validProxyLeaf: return "checkmark.seal.fill"
            case .notConfigured: return "exclamationmark.circle.fill"
            case .missing: return proxiesMap.isEmpty ? "questionmark.circle" : "xmark.octagon.fill"
            case .strategyGroup, .builtInNonProxy: return "xmark.octagon.fill"
            }
        }()

        HStack(spacing: 6) {
            Image(systemName: icon)
                .foregroundStyle(color)
            if case .missing = status, proxiesMap.isEmpty {
                Text("已填写「\(outboundName)」（离线待校验：连接 Clash 后将自动核验是否为独立代理叶子节点）")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } else {
                Text(status.summary)
                    .font(.caption)
                    .foregroundStyle(color)
            }
        }
    }

    private func proxyRow(_ proxy: ClashProxyInfo) -> some View {
        let isValid = proxy.isSelectableProxyLeaf
        let isSelected = proxy.name == outboundName.trimmingCharacters(in: .whitespacesAndNewlines)
        let reasonText: String = {
            if proxy.isSelectableProxyLeaf {
                return "独立代理叶子节点（\(proxy.type) · 合规可选）"
            } else if proxy.isStrategyGroup {
                return "可回退策略组（\(proxy.type)）· 禁止选择"
            } else {
                return "内建直连/阻断节点（\(proxy.type)）· 禁止选择"
            }
        }()

        return Button {
            if isValid {
                rejectedWarning = nil
                outboundName = proxy.name
                onSelectValid(proxy.name)
            } else if proxy.isStrategyGroup {
                rejectedWarning = "禁止选择策略组「\(proxy.name)」（\(proxy.type)）：策略组存在回退直连或漂移风险，必须选择具体的独立代理叶子节点。"
            } else {
                rejectedWarning = "禁止选择内建节点「\(proxy.name)」（\(proxy.type)）：围栏专属线路必须选择真实的独立代理节点。"
            }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: isValid ? (isSelected ? "checkmark.circle.fill" : "circle") : "xmark.octagon.fill")
                    .foregroundStyle(isValid ? (isSelected ? Color.accentColor : Color.green) : Color.red)

                VStack(alignment: .leading, spacing: 1) {
                    HStack(spacing: 6) {
                        Text(proxy.name)
                            .font(.system(size: 12, weight: isSelected ? .semibold : .medium))
                            .foregroundStyle(isValid ? Color.primary : Color.red)
                        Text(proxy.type)
                            .font(.system(size: 10, weight: .medium, design: .monospaced))
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background((isValid ? Color.green : Color.red).opacity(0.14), in: Capsule())
                            .foregroundStyle(isValid ? Color.green : Color.red)
                    }
                    Text(reasonText)
                        .font(.system(size: 10))
                        .foregroundStyle(isValid ? Color.secondary : Color.red.opacity(0.85))
                }

                Spacer()

                if isSelected && isValid {
                    Text("当前已选")
                        .font(.caption2)
                        .foregroundStyle(Color.accentColor)
                }
            }
            .padding(.horizontal, 9)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: AppleDesignTokens.controlCornerRadius, style: .continuous)
                    .fill(
                        isSelected && isValid
                            ? Color.accentColor.opacity(0.14)
                            : (isValid ? Color.clear : Color.red.opacity(0.06))
                    )
            )
            .appleHoverHighlight(cornerRadius: AppleDesignTokens.controlCornerRadius, hoverOpacity: isSelected ? 0 : 0.04)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}
