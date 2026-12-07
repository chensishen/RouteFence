//! 守护状态机决策（`paused` / `yieldedToVPN` / `blocking`）。
//!
//! 直接移植自 `Sources/RouteGuardCore/Guardian/GuardianDecisionEngine.swift`，保证 Windows
//! 与 macOS 两个版本对同一份 `GuardianConfig` 得出相同的目标状态与 DNS 刷新判断。
//! 纯函数、无副作用，可在 macOS 上单元测试。

use rf_proto::{GuardianConfig, GuardianState};

/// 单次决策结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianDecision {
    pub target_state: GuardianState,
    pub should_flush_dns: bool,
    pub reason: String,
}

/// 基于配置与实时 TUN/VPN 信号计算目标状态。
///
/// - `paused`：总开关关闭，或无已启用围栏内应用
/// - `yieldedToVPN`：总开关开、有已启用应用、未激活切换屏障、VPN 健康（含实时 TUN）、规则集健康
/// - `blocking`：其余情况（切换屏障、VPN 关闭、规则异常等）
///
/// `live_tun_active` 为 `None` 表示不掌握实时 TUN 信号（Windows 守护不内建 TUN），
/// 此时只看配置里的 `vpnHealthy`。
pub fn decide_state(config: &GuardianConfig, live_tun_active: Option<bool>) -> GuardianState {
    let sanitized = config.sanitized();
    if !sanitized.master_enabled {
        return GuardianState::Paused;
    }
    if sanitized.enabled_apps().is_empty() {
        return GuardianState::Paused;
    }
    // 切换屏障：客户端/节点/配置切换期间强制保持阻断，即使 Clash 的 TUN 仍暂时存在。
    if sanitized.transition_blocking {
        return GuardianState::Blocking;
    }
    let effective_vpn_healthy = match live_tun_active {
        Some(live) => sanitized.vpn_healthy && live,
        None => sanitized.vpn_healthy,
    };
    if effective_vpn_healthy && sanitized.expected_rule_providers_healthy {
        return GuardianState::YieldedToVpn;
    }
    GuardianState::Blocking
}

/// 判断本次状态/配置变更是否需要刷新系统 DNS 缓存（对应 Swift `shouldFlushDNS`）。
///
/// 触发条件：进入或离开 `blocking`；总开关由开切关；切换屏障由开切关；任一已启用应用被
/// 停用或移除（按 ID 或主路径）；`flushDNSNonce` 递增；首次同步携带非零 `flushDNSNonce`。
pub fn should_flush_dns(
    previous_state: GuardianState,
    next_state: GuardianState,
    previous_config: Option<&GuardianConfig>,
    next_config: &GuardianConfig,
) -> bool {
    // 1. 进入或离开 blocking。
    if (previous_state == GuardianState::Blocking) != (next_state == GuardianState::Blocking) {
        return true;
    }

    let next_sanitized = next_config.sanitized();

    let Some(previous_config) = previous_config else {
        // 首次同步时若显式携带非零 flushDNSNonce，执行一次刷新。
        return next_sanitized.flush_dns_nonce > 0;
    };

    let prev_sanitized = previous_config.sanitized();

    // 2. 总开关由开切关。
    if prev_sanitized.master_enabled && !next_sanitized.master_enabled {
        return true;
    }

    // 3. 切换屏障由开切关。
    if prev_sanitized.transition_blocking && !next_sanitized.transition_blocking {
        return true;
    }

    // 4. 任一已启用应用被停用或移除（按 ID 与主路径各比一次）。
    let prev_enabled = prev_sanitized.enabled_apps();
    let next_enabled = next_sanitized.enabled_apps();
    let prev_ids: std::collections::HashSet<&str> = prev_enabled.iter().map(|a| a.id.as_str()).collect();
    let next_ids: std::collections::HashSet<&str> = next_enabled.iter().map(|a| a.id.as_str()).collect();
    if !prev_ids.is_subset(&next_ids) {
        return true;
    }
    let prev_paths: std::collections::HashSet<&str> =
        prev_enabled.iter().map(|a| a.bundle_path.as_str()).collect();
    let next_paths: std::collections::HashSet<&str> =
        next_enabled.iter().map(|a| a.bundle_path.as_str()).collect();
    if !prev_paths.is_subset(&next_paths) {
        return true;
    }

    // 5. 显式 DNS 刷新序号递增。
    if next_sanitized.flush_dns_nonce > prev_sanitized.flush_dns_nonce {
        return true;
    }

    false
}

/// 一步计算目标状态、DNS 刷新决策与原因描述（对应 Swift `evaluate`）。
pub fn evaluate(
    previous_state: GuardianState,
    previous_config: Option<&GuardianConfig>,
    next_config: &GuardianConfig,
    live_tun_active: Option<bool>,
) -> GuardianDecision {
    let sanitized = next_config.sanitized();
    let next_state = decide_state(&sanitized, live_tun_active);
    let flush = should_flush_dns(previous_state, next_state, previous_config, &sanitized);

    let reason = match next_state {
        GuardianState::Paused => {
            if sanitized.master_enabled {
                "无已启用围栏内应用，暂停守护".to_string()
            } else {
                "围栏总开关已关闭，暂停守护".to_string()
            }
        }
        GuardianState::YieldedToVpn => "VPN 与置顶规则健康，守护让权至 Clash".to_string(),
        GuardianState::Blocking => {
            if sanitized.transition_blocking {
                "切换屏障已激活，守护强制阻断防泄漏".to_string()
            } else if live_tun_active == Some(false) {
                "检测到系统 Clash TUN 已离线，立即接管阻断".to_string()
            } else if !sanitized.vpn_healthy {
                "VPN 未运行或异常，守护接管阻断".to_string()
            } else {
                "置顶规则异常，守护接管阻断".to_string()
            }
        }
    };

    GuardianDecision { target_state: next_state, should_flush_dns: flush, reason }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rf_proto::GuardianAppEntry;

    const APP: &str = r"C:\Program Files\App\App.exe";

    fn app(id: &str, path: &str) -> GuardianAppEntry {
        GuardianAppEntry::new(id, "App", path, vec![], true)
    }

    fn config(master: bool, apps: Vec<GuardianAppEntry>, vpn: bool, rules: bool, transition: bool) -> GuardianConfig {
        GuardianConfig::new(
            master,
            false,
            apps,
            vpn,
            "http://127.0.0.1:9090",
            rules,
            0,
            transition,
        )
    }

    fn healthy() -> GuardianConfig {
        config(true, vec![app("a", APP)], true, true, false)
    }

    #[test]
    fn paused_when_master_off_or_no_enabled_apps() {
        assert_eq!(decide_state(&config(false, vec![app("a", APP)], true, true, false), None), GuardianState::Paused);
        assert_eq!(decide_state(&config(true, vec![], true, true, false), None), GuardianState::Paused);
        let mut disabled = app("a", APP);
        disabled.enabled = false;
        assert_eq!(decide_state(&config(true, vec![disabled], true, true, false), None), GuardianState::Paused);
        // 受保护路径会被 sanitized 丢弃，等价于没有应用。
        assert_eq!(
            decide_state(&config(true, vec![app("x", r"C:\Windows\System32\cmd.exe")], true, true, false), None),
            GuardianState::Paused
        );
    }

    #[test]
    fn yielded_only_when_vpn_and_rules_healthy() {
        assert_eq!(decide_state(&healthy(), None), GuardianState::YieldedToVpn);
        assert_eq!(decide_state(&config(true, vec![app("a", APP)], false, true, false), None), GuardianState::Blocking);
        assert_eq!(decide_state(&config(true, vec![app("a", APP)], true, false, false), None), GuardianState::Blocking);
    }

    #[test]
    fn transition_barrier_forces_blocking_even_when_healthy() {
        assert_eq!(
            decide_state(&config(true, vec![app("a", APP)], true, true, true), None),
            GuardianState::Blocking
        );
    }

    #[test]
    fn live_tun_signal_overrides_vpn_healthy() {
        assert_eq!(decide_state(&healthy(), Some(false)), GuardianState::Blocking);
        assert_eq!(decide_state(&healthy(), Some(true)), GuardianState::YieldedToVpn);
    }

    #[test]
    fn flush_on_entering_or_leaving_blocking() {
        let prev = config(true, vec![app("a", APP)], false, true, false);
        let next = healthy();
        assert_eq!(previous_decision_state(&prev), GuardianState::Blocking);
        assert!(should_flush_dns(GuardianState::Blocking, GuardianState::Paused, Some(&prev), &config(false, vec![], true, true, false)));
        assert!(should_flush_dns(GuardianState::Paused, GuardianState::Blocking, Some(&prev), &config(true, vec![app("a", APP)], false, true, false)));
        assert!(!should_flush_dns(GuardianState::YieldedToVpn, GuardianState::YieldedToVpn, Some(&next), &next));
    }

    fn previous_decision_state(config: &GuardianConfig) -> GuardianState {
        decide_state(config, None)
    }

    #[test]
    fn flush_when_master_off_barrier_released_app_removed_or_nonce_bumped() {
        let base = healthy();
        // 总开关由开切关（两个非 blocking 状态之间，避免被规则 1 抢先命中）。
        let off = config(false, vec![app("a", APP)], true, true, false);
        assert!(should_flush_dns(GuardianState::YieldedToVpn, GuardianState::Paused, Some(&base), &off));
        // 屏障解除。
        let barrier = config(true, vec![app("a", APP)], true, false, true);
        assert!(should_flush_dns(GuardianState::Blocking, GuardianState::Blocking, Some(&barrier), &healthy()));
        // 应用被移除。
        assert!(should_flush_dns(
            GuardianState::YieldedToVpn,
            GuardianState::YieldedToVpn,
            Some(&config(true, vec![app("a", APP), app("b", r"C:\B.exe")], true, true, false)),
            &config(true, vec![app("a", APP)], true, true, false)
        ));
        // nonce 递增。
        let mut bumped = healthy();
        bumped.flush_dns_nonce = 5;
        assert!(should_flush_dns(GuardianState::YieldedToVpn, GuardianState::YieldedToVpn, Some(&base), &bumped));
    }

    #[test]
    fn no_flush_for_irrelevant_changes() {
        let base = healthy();
        let mut renamed = healthy();
        renamed.apps[0].name = "Renamed".into();
        assert!(!should_flush_dns(GuardianState::YieldedToVpn, GuardianState::YieldedToVpn, Some(&base), &renamed));
        // 新增应用不触发刷新。
        let mut added = healthy();
        added.apps.push(app("b", r"C:\B.exe"));
        assert!(!should_flush_dns(GuardianState::YieldedToVpn, GuardianState::YieldedToVpn, Some(&base), &added));
        // 首次同步且 nonce 为 0：不刷新。
        assert!(!should_flush_dns(GuardianState::Paused, GuardianState::YieldedToVpn, None, &base));
    }

    #[test]
    fn first_sync_with_nonzero_nonce_flushes() {
        let mut cfg = healthy();
        cfg.flush_dns_nonce = 3;
        assert!(should_flush_dns(GuardianState::Paused, GuardianState::YieldedToVpn, None, &cfg));
    }

    #[test]
    fn evaluate_reports_reason() {
        assert!(evaluate(GuardianState::Paused, None, &healthy(), None).reason.contains("让权"));
        let blocking = config(true, vec![app("a", APP)], false, true, false);
        let decision = evaluate(GuardianState::Paused, None, &blocking, None);
        assert_eq!(decision.target_state, GuardianState::Blocking);
        assert!(decision.reason.contains("VPN"));
        assert!(decision.should_flush_dns);
    }
}
