//! 内置无 VPN 断网守护的决策状态机（纯函数、确定性）。
//!
//! 移植自 `Sources/RouteGuardCore/Guardian/GuardianDecisionEngine.swift`，作为**唯一事实来源**：
//! `rf-daemon` 的三态决策改为转调本模块（`rf-daemon/src/decision.rs`）。为避免 `rf-core` 与
//! `rf-proto` 形成循环依赖（`rf-proto` 已依赖 `rf-core`），这里使用中立的
//! [`GuardianConfigSnapshot`] 输入而不是直接依赖 `rf-proto` 的 `GuardianConfig`；调用方
//! 负责先对配置做 IPC 边界消毒（`GuardianConfig::sanitized()`）再填充快照。

/// 目标守护状态（中立枚举，与 `rf-proto::GuardianState` 一一对应）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GuardianTargetState {
    Paused,
    YieldedToVpn,
    Blocking,
}

/// 决策所需的配置快照（已消毒）。只保留判定用到的最小字段，避免依赖 `rf-proto` 类型。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GuardianConfigSnapshot {
    pub master_enabled: bool,
    /// 已启用围栏内应用的 ID（去重前由调用方按 `enabled_apps()` 收集）。
    pub enabled_app_ids: Vec<String>,
    /// 已启用围栏内应用的主可执行文件路径（用于 DNS 刷新判定）。
    pub enabled_app_paths: Vec<String>,
    pub vpn_healthy: bool,
    pub expected_rule_providers_healthy: bool,
    pub transition_blocking: bool,
    pub flush_dns_nonce: i64,
}

impl GuardianConfigSnapshot {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        master_enabled: bool,
        enabled_app_ids: Vec<String>,
        enabled_app_paths: Vec<String>,
        vpn_healthy: bool,
        expected_rule_providers_healthy: bool,
        transition_blocking: bool,
        flush_dns_nonce: i64,
    ) -> Self {
        Self {
            master_enabled,
            enabled_app_ids,
            enabled_app_paths,
            vpn_healthy,
            expected_rule_providers_healthy,
            transition_blocking,
            flush_dns_nonce,
        }
    }

    /// 已启用围栏内应用数量。
    pub fn enabled_app_count(&self) -> usize {
        self.enabled_app_ids.len()
    }
}

/// 单次决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianDecision {
    pub target_state: GuardianTargetState,
    pub should_flush_dns: bool,
    pub reason: String,
}

/// 基于配置快照与实时 TUN 信号计算目标守护状态。
///
/// - `Paused`：总开关关闭，或无已启用围栏内应用
/// - `Blocking`：切换屏障激活（强制封闭，即使 TUN 暂时存在）
/// - `YieldedToVpn`：开关开、有已启用应用、无切换屏障、VPN 健康（含实时 TUN）且规则集健康
/// - `Blocking`：其余情况（VPN 关闭/未启动/内核失联/非 Rule 模式/规则异常）
///
/// `live_tun_active` 为 `None` 表示不掌握实时 TUN 信号，此时只看 `vpn_healthy`。
pub fn decide_state(snapshot: &GuardianConfigSnapshot, live_tun_active: Option<bool>) -> GuardianTargetState {
    if !snapshot.master_enabled {
        return GuardianTargetState::Paused;
    }
    if snapshot.enabled_app_count() == 0 {
        return GuardianTargetState::Paused;
    }
    // 切换屏障：客户端/节点/配置切换期间强制保持阻断，即使 Clash 的 TUN 仍暂时存在。
    if snapshot.transition_blocking {
        return GuardianTargetState::Blocking;
    }
    let effective_vpn_healthy = match live_tun_active {
        Some(live) => snapshot.vpn_healthy && live,
        None => snapshot.vpn_healthy,
    };
    if effective_vpn_healthy && snapshot.expected_rule_providers_healthy {
        return GuardianTargetState::YieldedToVpn;
    }
    GuardianTargetState::Blocking
}

/// 判断本次状态/配置变更是否需要刷新系统 DNS 缓存（对应 Swift `shouldFlushDNS`）。
///
/// 触发条件：进入或离开 `blocking`；总开关由开切关；切换屏障由开切关；任一已启用应用被
/// 停用或移除（按 ID 或主路径）；`flush_dns_nonce` 递增；首次同步携带非零 nonce。
pub fn should_flush_dns(
    previous_state: GuardianTargetState,
    next_state: GuardianTargetState,
    previous: Option<&GuardianConfigSnapshot>,
    next: &GuardianConfigSnapshot,
) -> bool {
    // 1. 进入或离开 blocking。
    if (previous_state == GuardianTargetState::Blocking)
        != (next_state == GuardianTargetState::Blocking)
    {
        return true;
    }

    let Some(previous) = previous else {
        // 首次同步时若显式携带非零 flushDNSNonce，执行一次刷新。
        return next.flush_dns_nonce > 0;
    };

    // 2. 总开关由开切关。
    if previous.master_enabled && !next.master_enabled {
        return true;
    }

    // 3. 切换屏障由开切关。
    if previous.transition_blocking && !next.transition_blocking {
        return true;
    }

    // 4. 任一已启用应用被停用或移除（按 ID 与主路径各比一次）。
    if !is_subset(&previous.enabled_app_ids, &next.enabled_app_ids) {
        return true;
    }
    if !is_subset(&previous.enabled_app_paths, &next.enabled_app_paths) {
        return true;
    }

    // 5. 显式 DNS 刷新序号递增。
    if next.flush_dns_nonce > previous.flush_dns_nonce {
        return true;
    }

    false
}

/// 一步计算目标状态、DNS 刷新决策与原因描述（对应 Swift `evaluate`）。
pub fn evaluate(
    previous_state: GuardianTargetState,
    previous: Option<&GuardianConfigSnapshot>,
    next: &GuardianConfigSnapshot,
    live_tun_active: Option<bool>,
) -> GuardianDecision {
    let next_state = decide_state(next, live_tun_active);
    let flush = should_flush_dns(previous_state, next_state, previous, next);
    let reason = reason_for(next, next_state, live_tun_active);
    GuardianDecision {
        target_state: next_state,
        should_flush_dns: flush,
        reason,
    }
}

fn reason_for(
    snapshot: &GuardianConfigSnapshot,
    state: GuardianTargetState,
    live_tun_active: Option<bool>,
) -> String {
    match state {
        GuardianTargetState::Paused => {
            if snapshot.master_enabled {
                String::from("无已启用围栏内应用，暂停守护")
            } else {
                String::from("围栏总开关已关闭，暂停守护")
            }
        }
        GuardianTargetState::YieldedToVpn => String::from("VPN 与置顶规则健康，守护让权至 Clash"),
        GuardianTargetState::Blocking => {
            if snapshot.transition_blocking {
                String::from("切换屏障已激活，守护强制阻断防泄漏")
            } else if live_tun_active == Some(false) {
                String::from("检测到系统 Clash TUN 已离线，立即接管阻断")
            } else if !snapshot.vpn_healthy {
                String::from("VPN 未运行或异常，守护接管阻断")
            } else {
                String::from("置顶规则异常，守护接管阻断")
            }
        }
    }
}

fn is_subset(left: &[String], right: &[String]) -> bool {
    let right: std::collections::HashSet<&str> = right.iter().map(String::as_str).collect();
    left.iter().all(|item| right.contains(item.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const APP: &str = r"C:\Program Files\App\App.exe";

    fn snapshot(master: bool, enabled: usize, vpn: bool, rules: bool, transition: bool) -> GuardianConfigSnapshot {
        GuardianConfigSnapshot::new(
            master,
            (0..enabled).map(|i| format!("a{i}")).collect(),
            (0..enabled).map(|_| APP.to_string()).collect(),
            vpn,
            rules,
            transition,
            0,
        )
    }

    #[test]
    fn paused_when_master_off_or_no_enabled_apps() {
        assert_eq!(decide_state(&snapshot(false, 1, true, true, false), None), GuardianTargetState::Paused);
        assert_eq!(decide_state(&snapshot(true, 0, true, true, false), None), GuardianTargetState::Paused);
    }

    #[test]
    fn yielded_only_when_vpn_and_rules_healthy() {
        assert_eq!(decide_state(&snapshot(true, 1, true, true, false), None), GuardianTargetState::YieldedToVpn);
        assert_eq!(decide_state(&snapshot(true, 1, false, true, false), None), GuardianTargetState::Blocking);
        assert_eq!(decide_state(&snapshot(true, 1, true, false, false), None), GuardianTargetState::Blocking);
    }

    #[test]
    fn transition_barrier_forces_blocking_even_when_healthy() {
        assert_eq!(decide_state(&snapshot(true, 1, true, true, true), None), GuardianTargetState::Blocking);
    }

    #[test]
    fn live_tun_signal_overrides_vpn_healthy() {
        assert_eq!(decide_state(&snapshot(true, 1, true, true, false), Some(false)), GuardianTargetState::Blocking);
        assert_eq!(decide_state(&snapshot(true, 1, true, true, false), Some(true)), GuardianTargetState::YieldedToVpn);
    }

    #[test]
    fn flush_on_entering_or_leaving_blocking() {
        let blocking = snapshot(true, 1, false, true, false);
        let healthy = snapshot(true, 1, true, true, false);
        assert!(should_flush_dns(GuardianTargetState::Blocking, GuardianTargetState::Paused, Some(&blocking), &snapshot(false, 0, true, true, false)));
        assert!(should_flush_dns(GuardianTargetState::Paused, GuardianTargetState::Blocking, Some(&blocking), &blocking));
        assert!(!should_flush_dns(GuardianTargetState::YieldedToVpn, GuardianTargetState::YieldedToVpn, Some(&healthy), &healthy));
    }

    #[test]
    fn flush_when_master_off_barrier_released_app_removed_or_nonce_bumped() {
        let base = snapshot(true, 1, true, true, false);
        let off = snapshot(false, 1, true, true, false);
        assert!(should_flush_dns(GuardianTargetState::YieldedToVpn, GuardianTargetState::Paused, Some(&base), &off));

        let barrier = snapshot(true, 1, true, false, true);
        assert!(should_flush_dns(GuardianTargetState::Blocking, GuardianTargetState::Blocking, Some(&barrier), &base));

        let two = GuardianConfigSnapshot::new(true, vec!["a0".into(), "b".into()], vec![APP.into(), r"C:\B.exe".into()], true, true, false, 0);
        assert!(should_flush_dns(GuardianTargetState::YieldedToVpn, GuardianTargetState::YieldedToVpn, Some(&two), &base));

        let mut bumped = base.clone();
        bumped.flush_dns_nonce = 5;
        assert!(should_flush_dns(GuardianTargetState::YieldedToVpn, GuardianTargetState::YieldedToVpn, Some(&base), &bumped));
    }

    #[test]
    fn no_flush_for_irrelevant_changes() {
        let base = snapshot(true, 1, true, true, false);
        let mut added = base.clone();
        added.enabled_app_ids.push("b".into());
        added.enabled_app_paths.push(r"C:\B.exe".into());
        assert!(!should_flush_dns(GuardianTargetState::YieldedToVpn, GuardianTargetState::YieldedToVpn, Some(&base), &added));
        assert!(!should_flush_dns(GuardianTargetState::Paused, GuardianTargetState::YieldedToVpn, None, &base));
    }

    #[test]
    fn first_sync_with_nonzero_nonce_flushes() {
        let mut cfg = snapshot(true, 1, true, true, false);
        cfg.flush_dns_nonce = 3;
        assert!(should_flush_dns(GuardianTargetState::Paused, GuardianTargetState::YieldedToVpn, None, &cfg));
    }

    #[test]
    fn evaluate_reports_reason() {
        assert!(evaluate(GuardianTargetState::Paused, None, &snapshot(true, 1, true, true, false), None).reason.contains("让权"));
        let blocking = snapshot(true, 1, false, true, false);
        let decision = evaluate(GuardianTargetState::Paused, None, &blocking, None);
        assert_eq!(decision.target_state, GuardianTargetState::Blocking);
        assert!(decision.reason.contains("VPN"));
        assert!(decision.should_flush_dns);
    }
}
