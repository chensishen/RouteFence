import Foundation

/// 守护引擎单次决策结果（纯值类型、确定性）
public struct GuardianDecision: Equatable, Sendable {
    public let targetState: GuardianState
    public let shouldFlushDNS: Bool
    public let reason: String

    public init(targetState: GuardianState, shouldFlushDNS: Bool, reason: String) {
        self.targetState = targetState
        self.shouldFlushDNS = shouldFlushDNS
        self.reason = reason
    }
}

/// 内置无 VPN 断网守护决策状态机（纯函数、确定性、Sendable）
public enum GuardianDecisionEngine: Sendable {
    /// 基于配置与实时 TUN/VPN 信号计算目标守护状态：
    /// - `.paused`: `masterEnabled == false` 或无已启用围栏内应用
    /// - `.blocking`: `transitionBlocking == true`（切换屏障激活，强制保持围栏封闭）
    /// - `.yieldedToVPN`: `masterEnabled == true` 且存在已启用应用，且未激活切换屏障，且 VPN 健康（含实时 TUN 活跃）且规则集健康
    /// - `.blocking`: 其余情况（VPN 关闭/未启动/内核失联/非 Rule 模式/规则异常）
    public static func decideState(
        config: GuardianConfig,
        liveTUNActive: Bool? = nil
    ) -> GuardianState {
        let sanitized = config.sanitized()
        guard sanitized.masterEnabled else {
            return .paused
        }
        guard !sanitized.enabledApps.isEmpty else {
            return .paused
        }

        // Transition Barrier: 客户端/节点/配置切换期间强制保持阻断，即使 Clash utun 仍暂时存在
        if sanitized.transitionBlocking {
            return .blocking
        }

        let effectiveVPNHealthy: Bool
        if let liveTUNActive {
            effectiveVPNHealthy = sanitized.vpnHealthy && liveTUNActive
        } else {
            effectiveVPNHealthy = sanitized.vpnHealthy
        }

        if effectiveVPNHealthy && sanitized.expectedRuleProvidersHealthy {
            return .yieldedToVPN
        }
        return .blocking
    }

    /// 判断本次状态/配置变更是否需要刷新系统 DNS 缓存（防止残留 Clash Fake-IP `198.18.x.x` 卡死，R3）：
    /// - 进入 `.blocking` 或离开 `.blocking`
    /// - `transitionBlocking` 从 `true` 切换为 `false`（切换屏障解除，立即丢弃陈旧套接字/Fake-IP）
    /// - `masterEnabled` 从 `true` 切换为 `false`
    /// - 任意先前已启用的应用被停用或移除
    /// - `flushDNSNonce` 递增
    public static func shouldFlushDNS(
        previousState: GuardianState,
        nextState: GuardianState,
        previousConfig: GuardianConfig?,
        nextConfig: GuardianConfig
    ) -> Bool {
        // 1. 进入或离开 blocking 状态
        if (previousState == .blocking) != (nextState == .blocking) {
            return true
        }

        let nextSanitized = nextConfig.sanitized()

        if let previousConfig {
            let prevSanitized = previousConfig.sanitized()

            // 2. 总开关由开切关
            if prevSanitized.masterEnabled && !nextSanitized.masterEnabled {
                return true
            }

            // 3. 切换屏障由开切关（transitionBlocking: true -> false）
            if prevSanitized.transitionBlocking && !nextSanitized.transitionBlocking {
                return true
            }

            // 4. 任意已启用应用被关闭或移除
            let prevEnabledIDs = Set(prevSanitized.enabledApps.map(\.id))
            let nextEnabledIDs = Set(nextSanitized.enabledApps.map(\.id))
            if !prevEnabledIDs.isSubset(of: nextEnabledIDs) {
                return true
            }
            let prevEnabledPaths = Set(prevSanitized.enabledApps.map(\.bundlePath))
            let nextEnabledPaths = Set(nextSanitized.enabledApps.map(\.bundlePath))
            if !prevEnabledPaths.isSubset(of: nextEnabledPaths) {
                return true
            }

            // 5. 显式 DNS 刷新序号递增
            if nextSanitized.flushDNSNonce > prevSanitized.flushDNSNonce {
                return true
            }
        } else {
            // 首次同步时若显式携带非零 flushDNSNonce，执行一次刷新
            if nextSanitized.flushDNSNonce > 0 {
                return true
            }
        }

        return false
    }

    /// 一步计算目标状态、DNS 刷新决策与原因描述
    public static func evaluate(
        previousState: GuardianState,
        previousConfig: GuardianConfig?,
        nextConfig: GuardianConfig,
        liveTUNActive: Bool? = nil
    ) -> GuardianDecision {
        let sanitized = nextConfig.sanitized()
        let nextState = decideState(config: sanitized, liveTUNActive: liveTUNActive)
        let flush = shouldFlushDNS(
            previousState: previousState,
            nextState: nextState,
            previousConfig: previousConfig,
            nextConfig: sanitized
        )

        let reason: String
        switch nextState {
        case .paused:
            reason = sanitized.masterEnabled
                ? "无已启用围栏内应用，暂停守护"
                : "围栏总开关已关闭，暂停守护"
        case .yieldedToVPN:
            reason = "VPN 与置顶规则健康，守护让权至 Clash"
        case .blocking:
            if sanitized.transitionBlocking {
                reason = "切换屏障已激活，守护强制阻断防泄漏"
            } else if liveTUNActive == false {
                reason = "检测到系统 Clash TUN 已离线，立即接管阻断"
            } else if !sanitized.vpnHealthy {
                reason = "VPN 未运行或异常，守护接管阻断"
            } else {
                reason = "置顶规则异常，守护接管阻断"
            }
        }

        return GuardianDecision(
            targetState: nextState,
            shouldFlushDNS: flush,
            reason: reason
        )
    }
}
