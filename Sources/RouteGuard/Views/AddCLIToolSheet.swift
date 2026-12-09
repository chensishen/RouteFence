import AppKit
import RouteGuardCore
import SwiftUI

public struct AddCLIToolSheet: View {
    @ObservedObject public var coordinator: AppCoordinator
    @Environment(\.dismiss) private var dismiss

    @ViewState private var customCommandInput: String = ""
    @ViewState private var customNameInput: String = ""
    @ViewState private var resolvedCustomTool: DiscoveredCLITool?
    @ViewState private var customResolutionError: String?
    @ViewState private var isSubmittingToolID: String?

    private static let customSectionID = "custom-cli-section"

    public init(coordinator: AppCoordinator) {
        self.coordinator = coordinator
    }

    public var body: some View {
        VStack(spacing: 0) {
            sheetHeader
            Divider()

            ScrollViewReader { scrollProxy in
                ScrollView {
                    VStack(alignment: .leading, spacing: 18) {
                        discoveredToolsSection(scrollProxy: scrollProxy)
                        customCommandSection
                            .id(Self.customSectionID)
                    }
                    .padding(18)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .frame(width: 640, height: 580)
        .background(Color(nsColor: .windowBackgroundColor))
        .onAppear {
            coordinator.refreshDiscoveredCLITools()
        }
    }

    // MARK: - Header

    private var sheetHeader: some View {
        HStack(alignment: .center, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(
                        LinearGradient(
                            colors: [Color.blue, Color.indigo],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 10, style: .continuous)
                            .strokeBorder(Color.white.opacity(0.22), lineWidth: 0.5)
                    )

                Image(systemName: "terminal.fill")
                    .font(.system(size: 19, weight: .semibold))
                    .foregroundStyle(.white)
            }
            .frame(width: 42, height: 42)
            .shadow(color: Color.blue.opacity(0.22), radius: 3, x: 0, y: 1)

            VStack(alignment: .leading, spacing: 2.5) {
                Text("添加命令行工具")
                    .font(.system(size: 16.5, weight: .bold))
                Text("支持 Claude Code、Antigravity CLI、Codex CLI 及任意可执行命令；自动解析软链接与自升级版本目录")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }

            Spacer(minLength: 8)

            HStack(spacing: 8) {
                Button {
                    coordinator.refreshDiscoveredCLITools()
                } label: {
                    Label("刷新扫描", systemImage: "arrow.clockwise")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("完成") {
                    dismiss()
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .keyboardShortcut(.cancelAction)
            }
        }
        .padding(18)
        .background(.ultraThinMaterial)
    }

    // MARK: - Section 1: Discovered Presets

    private func discoveredToolsSection(scrollProxy: ScrollViewProxy) -> some View {
        let tools = coordinator.discoveredCLITools
        let installedCount = tools.filter(\.isInstalled).count

        return VStack(alignment: .leading, spacing: 9) {
            HStack(alignment: .firstTextBaseline) {
                Text("本机检测到的常用 AI / 命令行工具")
                    .font(.system(size: 13.5, weight: .semibold))
                Spacer()
                Text("已检测到 \(installedCount) / \(tools.count) 项")
                    .font(.caption)
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }

            if tools.isEmpty {
                Text("正在扫描常见命令目录…")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(tools.enumerated()), id: \.element.id) { index, tool in
                        discoveredToolRow(tool, scrollProxy: scrollProxy)

                        if index < tools.count - 1 {
                            Divider()
                                .opacity(0.55)
                                .padding(.leading, 56)
                        }
                    }
                }
                .clipShape(RoundedRectangle(cornerRadius: AppleDesignTokens.cardCornerRadius, style: .continuous))
                .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 0)
            }
        }
    }

    private func discoveredToolRow(_ tool: DiscoveredCLITool, scrollProxy: ScrollViewProxy) -> some View {
        let isAdded = coordinator.isCLIToolAdded(tool)
        let isScriptOrWarning = tool.binaryKind.isScriptWrapper || tool.warningMessage != nil
        let statusColor: Color = tool.isInstalled ? (isScriptOrWarning ? .orange : .green) : .secondary

        return HStack(alignment: .top, spacing: 12) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(tool.isInstalled ? Color.blue.opacity(0.12) : Color.primary.opacity(0.06))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(
                                tool.isInstalled ? Color.blue.opacity(0.24) : AppleDesignTokens.hairlineBorder,
                                lineWidth: 0.5
                            )
                    )

                Image(systemName: tool.symbolName)
                    .font(.system(size: 15, weight: .semibold))
                    .foregroundStyle(tool.isInstalled ? Color.blue : Color.secondary)
            }
            .frame(width: 34, height: 34)
            .padding(.top, 1)

            VStack(alignment: .leading, spacing: 3.5) {
                HStack(spacing: 6) {
                    Text(tool.displayName)
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(tool.isInstalled ? Color.primary : Color.secondary)

                    Text(tool.isInstalled ? "已安装 · \(tool.binaryKind.displayLabel)" : "未检测到")
                        .font(.system(size: 10, weight: .semibold))
                        .padding(.horizontal, 6.5)
                        .padding(.vertical, 2)
                        .foregroundStyle(statusColor)
                        .background(statusColor.opacity(0.13), in: Capsule())
                        .overlay(
                            Capsule()
                                .strokeBorder(statusColor.opacity(0.24), lineWidth: 0.5)
                        )
                }

                Text(tool.subtitle)
                    .font(.system(size: 11.5))
                    .foregroundStyle(.secondary)

                if tool.isInstalled {
                    Text(tool.primaryPath)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                        .textSelection(.enabled)

                    Text(installedMetadataCaption(for: tool))
                        .font(.system(size: 10.5))
                        .foregroundStyle(.secondary)
                        .lineLimit(2)

                    if let warning = tool.warningMessage {
                        HStack(alignment: .top, spacing: 4) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10))
                                .foregroundStyle(.orange)
                                .padding(.top, 1.5)
                            Text(warning)
                                .font(.system(size: 10.5))
                                .foregroundStyle(.orange)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(.top, 1)
                    }
                }
            }

            Spacer(minLength: 8)

            rowActionButton(for: tool, isAdded: isAdded, scrollProxy: scrollProxy)
                .padding(.top, 2)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .appleHoverHighlight(cornerRadius: 0, hoverOpacity: 0.025)
    }

    @ViewBuilder
    private func rowActionButton(
        for tool: DiscoveredCLITool,
        isAdded: Bool,
        scrollProxy: ScrollViewProxy
    ) -> some View {
        if isAdded {
            Label("已加入", systemImage: "checkmark.circle.fill")
                .font(.system(size: 11, weight: .semibold))
                .foregroundStyle(.green)
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .background(Color.green.opacity(0.12), in: Capsule())
                .overlay(
                    Capsule()
                        .strokeBorder(Color.green.opacity(0.24), lineWidth: 0.5)
                )
        } else if tool.isInstalled {
            Button("加入围栏") {
                isSubmittingToolID = tool.id
                Task {
                    _ = await coordinator.addCLITool(tool)
                    isSubmittingToolID = nil
                }
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.small)
            .disabled(isSubmittingToolID == tool.id)
        } else {
            Button("手动指定") {
                prefillCustomInput(from: tool, scrollProxy: scrollProxy)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
        }
    }

    private func installedMetadataCaption(for tool: DiscoveredCLITool) -> String {
        var parts: [String] = []
        if !tool.extraPaths.isEmpty {
            parts.append("自动关联/版本路径 \(tool.extraPaths.count) 项")
        }
        if tool.matchedProcessNames.isEmpty {
            parts.append("进程名：仅按路径匹配")
        } else {
            parts.append("进程名：\(tool.matchedProcessNames.joined(separator: ", "))")
        }
        return parts.joined(separator: " · ")
    }

    private func prefillCustomInput(from tool: DiscoveredCLITool, scrollProxy: ScrollViewProxy) {
        let presetHint = CLIToolDiscovery.presets
            .first(where: { $0.id == tool.presetID || $0.id == tool.id })?
            .commandNames
            .first
        customCommandInput = presetHint ?? tool.displayName
        customNameInput = tool.displayName
        resolvedCustomTool = nil
        customResolutionError = nil
        withAnimation(.easeInOut(duration: 0.2)) {
            scrollProxy.scrollTo(Self.customSectionID, anchor: .bottom)
        }
    }

    // MARK: - Section 2: Arbitrary CLI Command / Path

    private var customCommandSection: some View {
        VStack(alignment: .leading, spacing: 9) {
            Text("添加任意命令行工具（命令名或绝对路径）")
                .font(.system(size: 13.5, weight: .semibold))

            VStack(alignment: .leading, spacing: 10) {
                HStack(spacing: 8) {
                    TextField("输入命令名（如 claude、codex、agy、curl）或绝对路径", text: $customCommandInput)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 12, design: .monospaced))
                        .onSubmit {
                            resolveCustomInput()
                        }

                    Button("查找解析") {
                        resolveCustomInput()
                    }
                    .buttonStyle(.bordered)
                    .disabled(customCommandInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)

                    Button("浏览文件…") {
                        pickCustomExecutable()
                    }
                    .buttonStyle(.bordered)
                }

                TextField("可选：自定义显示名称（留空自动识别）", text: $customNameInput)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
                    .onChange(of: customNameInput) { _, _ in
                        if resolvedCustomTool != nil {
                            resolveCustomInput()
                        }
                    }

                if let error = customResolutionError {
                    HStack(alignment: .top, spacing: 6) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(.red)
                            .padding(.top, 1)
                        Text(error)
                            .font(.system(size: 11.5))
                            .foregroundStyle(.red)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.red.opacity(0.09), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(Color.red.opacity(0.22), lineWidth: 0.5)
                    )
                }

                if let resolved = resolvedCustomTool {
                    resolvedPreviewCard(resolved)
                }
            }
            .appleCard(cornerRadius: AppleDesignTokens.cardCornerRadius, padding: 14)
        }
    }

    private func resolvedPreviewCard(_ tool: DiscoveredCLITool) -> some View {
        let isAdded = coordinator.isCLIToolAdded(tool)
        let kindColor: Color = (tool.binaryKind.isScriptWrapper || tool.warningMessage != nil) ? .orange : .green

        return VStack(alignment: .leading, spacing: 8) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: "checkmark.seal.fill")
                    .font(.system(size: 13))
                    .foregroundStyle(kindColor)

                Text(tool.displayName)
                    .font(.system(size: 13, weight: .semibold))

                Text(tool.binaryKind.displayLabel)
                    .font(.system(size: 10, weight: .semibold))
                    .padding(.horizontal, 6.5)
                    .padding(.vertical, 2)
                    .foregroundStyle(kindColor)
                    .background(kindColor.opacity(0.13), in: Capsule())

                Spacer()

                if isAdded {
                    Label("已加入", systemImage: "checkmark.circle.fill")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.green)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 4)
                        .background(Color.green.opacity(0.12), in: Capsule())
                } else {
                    Button("加入围栏") {
                        isSubmittingToolID = tool.id
                        Task {
                            let added = await coordinator.addCLITool(tool)
                            isSubmittingToolID = nil
                            if added {
                                customCommandInput = ""
                                customNameInput = ""
                                resolvedCustomTool = nil
                                customResolutionError = nil
                            } else {
                                customResolutionError = coordinator.lastErrorMessage
                            }
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(isSubmittingToolID == tool.id)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                HStack(alignment: .top, spacing: 6) {
                    Text("主路径：")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                    Text(tool.primaryPath)
                        .font(.system(size: 11, design: .monospaced))
                        .textSelection(.enabled)
                        .lineLimit(2)
                }

                if !tool.extraPaths.isEmpty {
                    HStack(alignment: .top, spacing: 6) {
                        Text("关联路径：")
                            .font(.system(size: 11, weight: .medium))
                            .foregroundStyle(.secondary)
                        Text(tool.extraPaths.joined(separator: " · "))
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(3)
                            .textSelection(.enabled)
                    }
                }

                HStack(alignment: .top, spacing: 6) {
                    Text("匹配进程名：")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                    Text(
                        tool.matchedProcessNames.isEmpty
                            ? "仅按路径匹配（脚本包装器已跳过通用解释器）"
                            : tool.matchedProcessNames.joined(separator: ", ")
                    )
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                }

                if let warning = tool.warningMessage {
                    HStack(alignment: .top, spacing: 5) {
                        Image(systemName: "exclamationmark.triangle.fill")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.orange)
                            .padding(.top, 1.5)
                        Text(warning)
                            .font(.system(size: 11))
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .padding(.top, 2)
                }
            }
        }
        .padding(11)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            Color(nsColor: .textBackgroundColor).opacity(0.65),
            in: RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: AppleDesignTokens.innerCornerRadius, style: .continuous)
                .strokeBorder(AppleDesignTokens.hairlineBorder, lineWidth: 0.5)
        )
    }

    // MARK: - Actions

    private func resolveCustomInput() {
        let trimmedName = customNameInput.trimmingCharacters(in: .whitespacesAndNewlines)
        let nameArg: String? = trimmedName.isEmpty ? nil : trimmedName

        switch CLIToolDiscovery.resolveCustomCommand(customCommandInput, customName: nameArg) {
        case .success(let tool):
            resolvedCustomTool = tool
            customResolutionError = nil
        case .failure(let error):
            resolvedCustomTool = nil
            customResolutionError = error.localizedDescription
        }
    }

    private func pickCustomExecutable() {
        let panel = NSOpenPanel()
        panel.title = "选择要加入围栏的命令行可执行文件"
        panel.prompt = "选择"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        panel.showsHiddenFiles = true

        let localBinURL = URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
            .appendingPathComponent(".local/bin", isDirectory: true)
        let homebrewBinURL = URL(fileURLWithPath: "/opt/homebrew/bin", isDirectory: true)
        var isDir: ObjCBool = false
        if FileManager.default.fileExists(atPath: localBinURL.path, isDirectory: &isDir), isDir.boolValue {
            panel.directoryURL = localBinURL
        } else if FileManager.default.fileExists(atPath: homebrewBinURL.path, isDirectory: &isDir), isDir.boolValue {
            panel.directoryURL = homebrewBinURL
        }

        if panel.runModal() == .OK, let url = panel.url {
            customCommandInput = url.path
            resolveCustomInput()
        }
    }
}
