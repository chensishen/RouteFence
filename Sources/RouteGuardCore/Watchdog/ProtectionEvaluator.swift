import Foundation

/// 保护状态评估结果（由纯函数 `ProtectionEvaluator.evaluate` 确定性产出）
public struct ProtectionEvaluation: Equatable, Sendable {
    public var state: ProtectionState
    public var statusLight: StatusLightColor
    public var headline: String
    public var detail: String
    public var warnings: [String]
    public var shouldBlockLine: Bool
    public var isCoreConsideredDown: Bool
    public var isGuardianActivelyBlocking: Bool

    public init(
        state: ProtectionState,
        statusLight: StatusLightColor,
        headline: String,
        detail: String = "",
        warnings: [String] = [],
        shouldBlockLine: Bool = false,
        isCoreConsideredDown: Bool = false,
        isGuardianActivelyBlocking: Bool = false
    ) {
        self.state = state
        self.statusLight = statusLight
        self.headline = headline
        self.detail = detail
        self.warnings = warnings
        self.shouldBlockLine = shouldBlockLine
        self.isCoreConsideredDown = isCoreConsideredDown
        self.isGuardianActivelyBlocking = isGuardianActivelyBlocking
    }
}

/// 纯函数、确定性保护状态评估器（遵循 R2 / R6 / K5 / 附录 A.4 #5）。
public enum ProtectionEvaluator {
    /// 连续探测失败达到该次数才判定 `core_down`，防止单次瞬时抖动误报
    public static let coreDownFailureThreshold: Int = 2

    /// 判断内置守护是否正在真实执行断网阻断（必须启用 blockNetwork、处于 blocking、且 TUN 与覆盖路由均就绪）
    public static func isGuardianActivelyBlocking(
        guardianStatus: GuardianStatus?,
        settings: AppSettings
    ) -> Bool {
        guard settings.onCoreDown == .blockNetwork else { return false }
        guard let status = guardianStatus else { return false }
        return status.state == .blocking && status.tunActive && status.routesInstalled
    }

    /// K5 出站合规判定：独立代理叶子节点不触发自动断网；策略组 / 内建伪出站 / 缺失出站必须触发 `lineDownBlocked`
    public static func shouldTriggerLineDownBlock(outboundSafety: OutboundSafetyStatus) -> Bool {
        !outboundSafety.isValid
    }

    /// 评估当前整体围栏保护状态与顶部状态灯颜色
    public static func evaluate(
        settings: AppSettings,
        health: HealthStatus,
        guardianStatus: GuardianStatus?,
        consecutiveCoreFailures: Int = 0,
        lineDownBlocked: Bool = false,
        hasOffRouteOrBypassAlert: Bool = false
    ) -> ProtectionEvaluation {
        let guardianBlocking = isGuardianActivelyBlocking(guardianStatus: guardianStatus, settings: settings)
        let coreDown = !health.coreReachable && consecutiveCoreFailures >= coreDownFailureThreshold
        let effectiveCoreReachable = health.coreReachable || consecutiveCoreFailures < coreDownFailureThreshold

        // 1. 围栏总开关关闭 -> 暂停
        if !settings.masterEnabled {
            return ProtectionEvaluation(
                state: .paused,
                statusLight: .yellow,
                headline: "围栏已暂停",
                detail: "围栏总开关已关闭，所有应用均按默认网络通行。",
                warnings: [],
                shouldBlockLine: false,
                isCoreConsideredDown: coreDown,
                isGuardianActivelyBlocking: false
            )
        }

        // 2. VPN 离线判定：内核连续失联 或 真实内核 TUN 网卡未激活 或 当前客户端已关闭 TUN（R6：准确区分「VPN 已关」与「VPN 已开 · 规则未生效」）
        let currentClientTUNDisabled = health.coreReachable && !health.tunConfigEnabled
        if !effectiveCoreReachable || !health.tunInterfaceActive || currentClientTUNDisabled {
            var reasons: [String] = []
            if !effectiveCoreReachable {
                reasons.append("Clash 内核失联（连续 \(consecutiveCoreFailures) 次探测失败）")
            }
            if currentClientTUNDisabled {
                reasons.append("当前 Clash 客户端已关闭 TUN 模式（tun.enable=false）")
            }
            if !health.tunInterfaceActive {
                reasons.append("未检测到活跃的 VPN TUN 网卡")
            }

            if guardianBlocking {
                let summary = "VPN 已关 · 围栏封闭中（\(reasons.joined(separator: "；"))）"
                return ProtectionEvaluation(
                    state: .vpnOfflineGuardianBlocking(summary: summary),
                    statusLight: .purple,
                    headline: "VPN 已关 · 围栏封闭中",
                    detail: summary,
                    warnings: [],
                    shouldBlockLine: false,
                    isCoreConsideredDown: coreDown,
                    isGuardianActivelyBlocking: true
                )
            } else {
                reasons.append(guardianNotBlockingReason(guardianStatus: guardianStatus, settings: settings))
                return ProtectionEvaluation(
                    state: .protectionFailed(reasons: reasons),
                    statusLight: .red,
                    headline: "保护失效",
                    detail: reasons.joined(separator: "；"),
                    warnings: [],
                    shouldBlockLine: false,
                    isCoreConsideredDown: coreDown,
                    isGuardianActivelyBlocking: false
                )
            }
        }

        // 3. VPN 已开启，但模式非 Rule 或置顶规则未生效（R6：「VPN 已开 · 规则未生效」）
        if !health.isRuleMode || !health.rulesValid {
            var reasons: [String] = []
            if !health.isRuleMode {
                let currentMode = health.mode.isEmpty ? "未知" : health.mode
                reasons.append("Clash 当前模式为 \(currentMode)（必须为 Rule 模式）")
            }
            if !health.rulesValid {
                if health.ruleValidationIssues.isEmpty {
                    reasons.append("围栏置顶规则未生效")
                } else {
                    reasons.append(contentsOf: health.ruleValidationIssues)
                }
            }

            if !guardianBlocking {
                reasons.append(guardianNotBlockingReason(guardianStatus: guardianStatus, settings: settings))
            }

            // A.4 #5：守护已接管阻断时显示紫色；守护未接管导致保护失效时显示红色
            let light: StatusLightColor = guardianBlocking ? .purple : .red
            let headline = guardianBlocking
                ? "VPN 已开 · 规则未生效（围栏封闭中）"
                : "VPN 已开 · 规则未生效"

            return ProtectionEvaluation(
                state: .vpnActiveRulesInvalid(reasons: reasons, guardianBlocking: guardianBlocking),
                statusLight: light,
                headline: headline,
                detail: reasons.joined(separator: "；"),
                warnings: [],
                shouldBlockLine: false,
                isCoreConsideredDown: false,
                isGuardianActivelyBlocking: guardianBlocking
            )
        }

        // 4. 手动关闭专属线路 -> 紫色围栏封闭
        if settings.blockAllManaged {
            return ProtectionEvaluation(
                state: .lineManuallyClosed,
                statusLight: .purple,
                headline: "专属线路已关闭 · 围栏封闭中",
                detail: "全部围栏内应用已切入 managed-apps-block → REJECT，绝不回退本地直连。",
                warnings: [],
                shouldBlockLine: true,
                isCoreConsideredDown: false,
                isGuardianActivelyBlocking: guardianBlocking
            )
        }

        // 5. K5 出站安全校验失败（策略组 / 内建伪出站 / 缺失）或已触发线路阻断 -> 紫色围栏封闭
        let outboundUnsafe = shouldTriggerLineDownBlock(outboundSafety: health.outboundSafety)
        if outboundUnsafe || lineDownBlocked {
            let reason = outboundUnsafe
                ? health.outboundSafety.summary
                : "专属线路异常，已自动切入围栏封闭（REJECT）"
            return ProtectionEvaluation(
                state: .lineDownBlocked(reason: reason),
                statusLight: .purple,
                headline: "出站不合规 · 围栏封闭中",
                detail: reason,
                warnings: [],
                shouldBlockLine: true,
                isCoreConsideredDown: false,
                isGuardianActivelyBlocking: guardianBlocking
            )
        }

        // 6. 正常运行（专线通行），汇总非致命告警（IPv6、DNS、代理叶子延迟超时、单次核心探测抖动、偏离/旁路告警）
        var warnings: [String] = []
        if !health.coreReachable && consecutiveCoreFailures > 0 {
            warnings.append("Clash 控制口瞬时探测失败（第 \(consecutiveCoreFailures) 次），等待重试确认")
        }
        if health.ipv6Enabled || health.dnsIPv6Enabled {
            warnings.append("IPv6 未关闭，存在直连泄漏风险")
        }
        if !health.dnsRespectRules {
            warnings.append("DNS 未启用 respect-rules，存在 DNS 泄漏风险")
        }
        if let delayError = health.outboundDelayError, !delayError.isEmpty {
            warnings.append("代理叶子节点延迟探测超时：\(delayError)")
        }
        if hasOffRouteOrBypassAlert {
            warnings.append("检测到出站偏离或疑似旁路直连告警")
        }

        let hasAnyWarning = hasOffRouteOrBypassAlert || !warnings.isEmpty
        return ProtectionEvaluation(
            state: .normal,
            statusLight: hasAnyWarning ? .yellow : .green,
            headline: hasAnyWarning ? "专线通行（存在告警）" : "专线通行",
            detail: warnings.isEmpty ? "围栏内应用正经由指定专属代理线路通行。" : warnings.joined(separator: "；"),
            warnings: warnings,
            shouldBlockLine: false,
            isCoreConsideredDown: false,
            isGuardianActivelyBlocking: false
        )
    }

    /// 根据状态与非致命告警推导顶部状态灯颜色（A.4 #5）
    public static func statusLight(
        for state: ProtectionState,
        hasWarnings: Bool = false
    ) -> StatusLightColor {
        switch state {
        case .normal:
            return hasWarnings ? .yellow : .green
        case .paused:
            return .yellow
        case .lineManuallyClosed, .lineDownBlocked, .vpnOfflineGuardianBlocking:
            return .purple
        case .vpnActiveRulesInvalid(_, let guardianBlocking):
            return guardianBlocking ? .purple : .red
        case .protectionFailed:
            return .red
        }
    }

    /// 计算单个围栏内应用的状态徽章（M3.8：仅 4 种，绝无「已冻结」）
    public static func appBadge(
        for app: ManagedApp,
        protectionState: ProtectionState,
        settings: AppSettings,
        hasAppAnomaly: Bool = false
    ) -> AppProtectionBadge {
        guard settings.masterEnabled, app.enabled else {
            return .outsideFence
        }

        switch protectionState {
        case .paused:
            return .outsideFence
        case .lineManuallyClosed, .lineDownBlocked, .vpnOfflineGuardianBlocking:
            return .fencedBlocked
        case .vpnActiveRulesInvalid(_, let guardianBlocking):
            return guardianBlocking ? .fencedBlocked : .lineAnomaly
        case .protectionFailed:
            return .lineAnomaly
        case .normal:
            return hasAppAnomaly ? .lineAnomaly : .routed
        }
    }

    private static func guardianNotBlockingReason(
        guardianStatus: GuardianStatus?,
        settings: AppSettings
    ) -> String {
        if settings.onCoreDown != .blockNetwork {
            return "当前策略为「仅断开连接」，未启用内置断网守护"
        }
        guard let status = guardianStatus else {
            return "内置断网守护未授权或 IPC 不可达"
        }
        let trimmedError = status.lastError?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmedError.isEmpty {
            return "内置断网守护异常（\(trimmedError)）"
        }
        switch status.state {
        case .paused:
            return "内置断网守护处于暂停状态"
        case .yieldedToVPN:
            return "内置断网守护尚未切入阻断状态"
        case .blocking:
            if !status.tunActive || !status.routesInstalled {
                return "内置断网守护 TUN 或覆盖路由未就绪"
            }
            return "内置断网守护当前状态为 \(status.state.rawValue)，未执行阻断"
        }
    }
}
