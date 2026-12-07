import AppKit
import Charts
import SwiftUI

/// Lightweight Apple macOS Sonoma / Sequoia HIG design tokens and reusable components.
public enum AppleDesignTokens {
    public static let cardCornerRadius: CGFloat = 12
    public static let innerCornerRadius: CGFloat = 10
    public static let controlCornerRadius: CGFloat = 8
    public static let hairlineBorder: Color = Color.primary.opacity(0.08)
    public static let rowDivider: Color = Color.primary.opacity(0.06)
    public static let cardShadowColor: Color = Color.black.opacity(0.045)
}

// MARK: - Surface Card Modifier

private struct AppleSurfaceCardModifier: ViewModifier {
    let cornerRadius: CGFloat
    let padding: CGFloat
    let borderColor: Color
    let shadowOpacity: Double

    func body(content: Content) -> some View {
        content
            .padding(padding)
            .background(
                Color(nsColor: .controlBackgroundColor).opacity(0.92),
                in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .strokeBorder(borderColor, lineWidth: 0.5)
            )
            .shadow(color: Color.black.opacity(shadowOpacity), radius: 6, x: 0, y: 2)
    }
}

// MARK: - Hover Highlight Modifier (uses @ViewState for CommandLineTools compatibility)

private struct AppleHoverHighlightModifier: ViewModifier {
    let cornerRadius: CGFloat
    let hoverOpacity: Double
    @ViewState private var isHovered: Bool = false

    func body(content: Content) -> some View {
        content
            .background(
                RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
                    .fill(isHovered ? Color.primary.opacity(hoverOpacity) : Color.clear)
            )
            .onHover { hovering in
                withAnimation(.easeOut(duration: 0.14)) {
                    isHovered = hovering
                }
            }
    }
}

public extension View {
    func appleCard(
        cornerRadius: CGFloat = AppleDesignTokens.cardCornerRadius,
        padding: CGFloat = 14,
        borderColor: Color = AppleDesignTokens.hairlineBorder,
        shadowOpacity: Double = 0.045
    ) -> some View {
        modifier(
            AppleSurfaceCardModifier(
                cornerRadius: cornerRadius,
                padding: padding,
                borderColor: borderColor,
                shadowOpacity: shadowOpacity
            )
        )
    }

    func appleHoverHighlight(
        cornerRadius: CGFloat = AppleDesignTokens.controlCornerRadius,
        hoverOpacity: Double = 0.05
    ) -> some View {
        modifier(AppleHoverHighlightModifier(cornerRadius: cornerRadius, hoverOpacity: hoverOpacity))
    }

    func appleTrafficChartStyle() -> some View {
        self
            .chartForegroundStyleScale([
                "下载": Color.accentColor,
                "上传": Color.teal
            ])
            .chartYAxis {
                AxisMarks(position: .leading) { _ in
                    AxisGridLine(stroke: StrokeStyle(lineWidth: 0.5, dash: [3, 3]))
                        .foregroundStyle(Color.primary.opacity(0.10))
                    AxisTick()
                        .foregroundStyle(Color.secondary.opacity(0.4))
                    AxisValueLabel()
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
            .chartXAxis {
                AxisMarks { _ in
                    AxisValueLabel()
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
            }
    }
}

// MARK: - macOS System Settings-style Section Card

public struct AppleSettingsCard<Content: View>: View {
    public let title: String
    public let subtitle: String
    public let icon: RouteFenceIconView?
    public let content: Content

    public init(
        title: String,
        subtitle: String,
        icon: RouteFenceIconView? = nil,
        @ViewBuilder content: () -> Content
    ) {
        self.title = title
        self.subtitle = subtitle
        self.icon = icon
        self.content = content()
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                if let icon {
                    icon
                        .frame(width: 36, height: 36)
                        .background(
                            Color.accentColor.opacity(0.10),
                            in: RoundedRectangle(cornerRadius: 9, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 9, style: .continuous)
                                .strokeBorder(Color.accentColor.opacity(0.18), lineWidth: 0.5)
                        )
                }

                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(.system(size: 13.5, weight: .semibold))
                    Text(subtitle)
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
            }

            content
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 16)
    }
}

// MARK: - KPI Metric Tile

public struct AppleMetricTile: View {
    public let title: String
    public let value: String
    public var subtitle: String?
    public var accent: Color
    public var compact: Bool

    public init(
        title: String,
        value: String,
        subtitle: String? = nil,
        accent: Color = .primary,
        compact: Bool = false
    ) {
        self.title = title
        self.value = value
        self.subtitle = subtitle
        self.accent = accent
        self.compact = compact
    }

    public var body: some View {
        VStack(alignment: .leading, spacing: compact ? 4 : 5) {
            HStack(spacing: 5) {
                if accent != .primary {
                    Circle()
                        .fill(accent)
                        .frame(width: 6, height: 6)
                }
                Text(title)
                    .font(.system(size: compact ? 10.5 : 11, weight: .medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Text(value)
                .font(.system(size: compact ? 13.5 : 18, weight: .bold, design: .rounded))
                .monospacedDigit()
                .foregroundStyle(accent)
                .lineLimit(1)
                .minimumScaleFactor(0.8)

            if let subtitle {
                Text(subtitle)
                    .font(.system(size: 10.5))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .appleCard(
            cornerRadius: compact ? AppleDesignTokens.innerCornerRadius : AppleDesignTokens.cardCornerRadius,
            padding: compact ? 11 : 13,
            borderColor: accent == .primary ? AppleDesignTokens.hairlineBorder : accent.opacity(0.18)
        )
    }
}
