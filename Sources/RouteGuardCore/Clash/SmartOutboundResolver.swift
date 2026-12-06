import Foundation

/// 出站自动解析来源（v1.5）
public enum OutboundResolutionSource: String, Equatable, Sendable {
    case pinnedCurrent
    case rememberedForClient
    case activeSelectorLeaf
    case singleAvailableLeaf
}

/// 出站自动解析结果（v1.5）
public enum OutboundResolutionResult: Equatable, Sendable {
    case keepCurrent(name: String, type: String)
    case switchTo(name: String, type: String, source: OutboundResolutionSource, detail: String)
    case unsafeActiveSelection(name: String, type: String, reason: String)
    case unavailable(reason: String)
}

/// Clash 主策略组当前选中目标解析结果
public enum ActiveSelectorTarget: Equatable, Sendable {
    case validLeaf(name: String, type: String, groupName: String)
    case unsafeBuiltIn(name: String, type: String, groupName: String)
}

/// 纯函数确定性引擎：从 Clash `/proxies` 快照中解析当前合规的独立代理叶子节点
/// - 严格遵循 F1 / F4 不变式：若用户在 Clash 中选中 `DIRECT` / `REJECT` / `PASS` / `COMPATIBLE` 等内建伪出站，
///   绝不跟随，直接返回 `.unsafeActiveSelection` 供调用方立即切入 fail-closed 阻断
public enum SmartOutboundResolver: Sendable {
    public static let maxTraversalDepth = 6

    /// 主策略组候选名称（按优先级排序，大小写不敏感匹配）
    public static let prioritySelectorNames: [String] = [
        "PROXY", "Proxy", "节点选择", "代理", "选择节点", "Select", "Manual"
    ]

    /// 解析目标独立代理叶子节点
    public static func resolve(
        currentOutbound: String,
        rememberedOutbound: String? = nil,
        proxies: [String: ClashProxyInfo],
        autoFollowActiveNode: Bool
    ) -> OutboundResolutionResult {
        let trimmedCurrent = currentOutbound.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedRemembered = rememberedOutbound?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""

        if autoFollowActiveNode {
            return resolveAutoFollow(
                currentOutbound: trimmedCurrent,
                rememberedOutbound: trimmedRemembered,
                proxies: proxies
            )
        } else {
            return resolveStrictLock(
                currentOutbound: trimmedCurrent,
                rememberedOutbound: trimmedRemembered,
                proxies: proxies
            )
        }
    }

    /// 按优先级定位主 Selector 策略组并递归展开 `now`（最多 6 层，带环路保护）
    public static func resolveActiveSelectorTarget(
        in proxies: [String: ClashProxyInfo]
    ) -> ActiveSelectorTarget? {
        let candidates = orderedSelectorCandidates(in: proxies)
        for group in candidates {
            if let target = walkSelectorChain(from: group, in: proxies) {
                return target
            }
        }
        return nil
    }

    // MARK: - Resolution Modes

    private static func resolveAutoFollow(
        currentOutbound: String,
        rememberedOutbound: String,
        proxies: [String: ClashProxyInfo]
    ) -> OutboundResolutionResult {
        // 1. 优先检查主策略组当前选中节点
        if let activeTarget = resolveActiveSelectorTarget(in: proxies) {
            switch activeTarget {
            case .unsafeBuiltIn(let name, let type, let groupName):
                return .unsafeActiveSelection(
                    name: name,
                    type: type,
                    reason: "Clash 策略组「\(groupName)」当前选中了内建直连/阻断节点 \(name)（\(type)），严禁跟随，已保持 fail-closed 阻断"
                )
            case .validLeaf(let leafName, let leafType, let groupName):
                if leafName == currentOutbound {
                    return .keepCurrent(name: leafName, type: leafType)
                }
                return .switchTo(
                    name: leafName,
                    type: leafType,
                    source: .activeSelectorLeaf,
                    detail: "已智能跟随 Clash 策略组「\(groupName)」当前节点：\(leafName)（\(leafType)）"
                )
            }
        }

        // 2. 无可用主策略组（例如扁平/单节点配置或策略组无有效指向）时的降级解析
        if !currentOutbound.isEmpty,
           let currentInfo = lookupProxy(named: currentOutbound, in: proxies),
           currentInfo.isSelectableProxyLeaf {
            return .keepCurrent(name: currentInfo.name, type: currentInfo.type)
        }

        if !rememberedOutbound.isEmpty,
           let rememberedInfo = lookupProxy(named: rememberedOutbound, in: proxies),
           rememberedInfo.isSelectableProxyLeaf {
            if rememberedInfo.name == currentOutbound {
                return .keepCurrent(name: rememberedInfo.name, type: rememberedInfo.type)
            }
            return .switchTo(
                name: rememberedInfo.name,
                type: rememberedInfo.type,
                source: .rememberedForClient,
                detail: "已恢复该客户端上次使用的合规代理节点：\(rememberedInfo.name)（\(rememberedInfo.type)）"
            )
        }

        let selectableLeaves = proxies.values
            .filter(\.isSelectableProxyLeaf)
            .sorted { $0.name < $1.name }

        if selectableLeaves.count == 1, let sole = selectableLeaves.first {
            if sole.name == currentOutbound {
                return .keepCurrent(name: sole.name, type: sole.type)
            }
            return .switchTo(
                name: sole.name,
                type: sole.type,
                source: .singleAvailableLeaf,
                detail: "当前配置仅有唯一可用代理节点，已自动切换至：\(sole.name)（\(sole.type)）"
            )
        }

        if selectableLeaves.isEmpty {
            return .unavailable(reason: "Clash 当前未返回任何合规的独立代理叶子节点")
        }
        return .unavailable(reason: "未识别到活跃主策略组，且存在 \(selectableLeaves.count) 个候选代理节点无法唯一确定，请手动指定专属出站")
    }

    private static func resolveStrictLock(
        currentOutbound: String,
        rememberedOutbound: String,
        proxies: [String: ClashProxyInfo]
    ) -> OutboundResolutionResult {
        if !currentOutbound.isEmpty {
            if let currentInfo = lookupProxy(named: currentOutbound, in: proxies) {
                if currentInfo.isSelectableProxyLeaf {
                    return .keepCurrent(name: currentInfo.name, type: currentInfo.type)
                }
                if currentInfo.isBuiltInNonProxy {
                    return .unavailable(reason: "已锁定出站 \(currentInfo.name) 为内建非代理节点（\(currentInfo.type)），禁止使用")
                }
                return .unavailable(reason: "已锁定出站 \(currentInfo.name) 为策略组（\(currentInfo.type)），禁止使用")
            }

            // currentOutbound 在当前客户端中缺失（常见于 FlClash ↔ Clash Verge 切换）：允许恢复该客户端记忆节点
            if !rememberedOutbound.isEmpty,
               let rememberedInfo = lookupProxy(named: rememberedOutbound, in: proxies),
               rememberedInfo.isSelectableProxyLeaf {
                return .switchTo(
                    name: rememberedInfo.name,
                    type: rememberedInfo.type,
                    source: .rememberedForClient,
                    detail: "当前节点「\(currentOutbound)」不存在，已恢复该客户端记忆的锁定节点：\(rememberedInfo.name)（\(rememberedInfo.type)）"
                )
            }

            return .unavailable(reason: "严格锁定模式下找不到指定出站节点：\(currentOutbound)")
        }

        // currentOutbound 为空时尝试恢复该客户端记忆节点
        if !rememberedOutbound.isEmpty,
           let rememberedInfo = lookupProxy(named: rememberedOutbound, in: proxies),
           rememberedInfo.isSelectableProxyLeaf {
            return .switchTo(
                name: rememberedInfo.name,
                type: rememberedInfo.type,
                source: .rememberedForClient,
                detail: "已恢复该客户端记忆的锁定节点：\(rememberedInfo.name)（\(rememberedInfo.type)）"
            )
        }

        return .unavailable(reason: "严格锁定模式下尚未配置可用的独立代理叶子出站")
    }

    // MARK: - Selector Discovery & Traversal

    private static func orderedSelectorCandidates(
        in proxies: [String: ClashProxyInfo]
    ) -> [ClashProxyInfo] {
        var result: [ClashProxyInfo] = []
        var seenNames: Set<String> = []

        let allSelectors = proxies.values
            .filter(isSelectorGroup)
            .sorted { $0.name < $1.name }

        // 1. 优先按主策略组候选名（大小写不敏感）匹配
        for candidateName in prioritySelectorNames {
            let lowered = candidateName.lowercased()
            let matches = allSelectors.filter { $0.name.lowercased() == lowered }
            for match in matches where seenNames.insert(match.name).inserted {
                result.append(match)
            }
        }

        // 2. 其余非 GLOBAL 的 Selector 策略组（须至少包含一个可达的独立代理叶子节点）
        let nonGlobalCandidates: [(info: ClashProxyInfo, directLeafCount: Int)] = allSelectors.compactMap { group in
            guard group.name.uppercased() != "GLOBAL",
                  !seenNames.contains(group.name) else {
                return nil
            }
            let directCount = directSelectableLeafCount(in: group, proxies: proxies)
            guard directCount > 0 || canReachSelectableLeaf(from: group, in: proxies) else {
                return nil
            }
            return (group, directCount)
        }
        .sorted { lhs, rhs in
            // 优先直接包含真实代理叶子的主选择组（而非 Apple/Domestic 等仅引用子组的辅助规则组）
            if (lhs.directLeafCount > 0) != (rhs.directLeafCount > 0) {
                return lhs.directLeafCount > 0
            }
            if lhs.directLeafCount != rhs.directLeafCount {
                return lhs.directLeafCount > rhs.directLeafCount
            }
            return lhs.info.name < rhs.info.name
        }

        for entry in nonGlobalCandidates where seenNames.insert(entry.info.name).inserted {
            result.append(entry.info)
        }

        // 3. 最后检查 GLOBAL 策略组
        for group in allSelectors where group.name.uppercased() == "GLOBAL" {
            if seenNames.insert(group.name).inserted {
                result.append(group)
            }
        }

        return result
    }

    private static func walkSelectorChain(
        from rootGroup: ClashProxyInfo,
        in proxies: [String: ClashProxyInfo]
    ) -> ActiveSelectorTarget? {
        guard var currentName = rootGroup.now?.trimmingCharacters(in: .whitespacesAndNewlines),
              !currentName.isEmpty else {
            return nil
        }

        var visited: Set<String> = [rootGroup.name]

        for _ in 0..<maxTraversalDepth {
            guard !currentName.isEmpty else { return nil }
            guard visited.insert(currentName).inserted else {
                // 检测到环路，安全终止
                return nil
            }

            if let info = lookupProxy(named: currentName, in: proxies) {
                if info.isBuiltInNonProxy {
                    return .unsafeBuiltIn(name: info.name, type: info.type, groupName: rootGroup.name)
                }
                if info.isSelectableProxyLeaf {
                    return .validLeaf(name: info.name, type: info.type, groupName: rootGroup.name)
                }
                if info.isStrategyGroup {
                    guard let next = info.now?.trimmingCharacters(in: .whitespacesAndNewlines),
                          !next.isEmpty else {
                        return nil
                    }
                    currentName = next
                    continue
                }
                return nil
            }

            // 即使 `/proxies` 中未显式返回内建节点条目，也对已知内建伪出站名执行 F1/F4 拦截
            if ClashProxyInfo.builtInNonProxyNames.contains(currentName.uppercased()) {
                return .unsafeBuiltIn(
                    name: currentName,
                    type: currentName.uppercased(),
                    groupName: rootGroup.name
                )
            }
            return nil
        }

        // 超过最大递归深度，安全终止
        return nil
    }

    private static func isSelectorGroup(_ info: ClashProxyInfo) -> Bool {
        info.type.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "selector"
    }

    private static func directSelectableLeafCount(
        in group: ClashProxyInfo,
        proxies: [String: ClashProxyInfo]
    ) -> Int {
        guard let members = group.all else { return 0 }
        var count = 0
        for memberName in members {
            if let member = lookupProxy(named: memberName, in: proxies), member.isSelectableProxyLeaf {
                count += 1
            }
        }
        return count
    }

    private static func canReachSelectableLeaf(
        from group: ClashProxyInfo,
        in proxies: [String: ClashProxyInfo]
    ) -> Bool {
        var visited: Set<String> = [group.name]
        var frontier: [String] = group.all ?? []
        if let now = group.now, !now.isEmpty {
            frontier.append(now)
        }

        var depth = 0
        while !frontier.isEmpty && depth < maxTraversalDepth {
            var nextFrontier: [String] = []
            for memberName in frontier {
                let trimmed = memberName.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty, visited.insert(trimmed).inserted else { continue }
                guard let info = lookupProxy(named: trimmed, in: proxies) else { continue }
                if info.isSelectableProxyLeaf {
                    return true
                }
                if info.isStrategyGroup {
                    if let subMembers = info.all {
                        nextFrontier.append(contentsOf: subMembers)
                    }
                    if let subNow = info.now, !subNow.isEmpty {
                        nextFrontier.append(subNow)
                    }
                }
            }
            frontier = nextFrontier
            depth += 1
        }
        return false
    }

    private static func lookupProxy(
        named name: String,
        in proxies: [String: ClashProxyInfo]
    ) -> ClashProxyInfo? {
        if let exact = proxies[name] {
            return exact
        }
        return proxies.values.first(where: { $0.name == name })
    }
}
