//! 守护状态机决策（`paused` / `yieldedToVPN` / `blocking`）。
//!
//! 决策逻辑的唯一事实来源是 [`rf_core::guardian::decision_engine`]（中立输入结构，避免
//! `rf-core` ↔ `rf-proto` 循环依赖）。本模块只负责把 `rf-proto::GuardianConfig` 消毒后转成
//! [`GuardianConfigSnapshot`]，调用引擎，再把结果映射回 `rf_proto::GuardianState`，从而让
//! `rf-daemon` 与最终用户界面共用同一份决策实现。

use rf_core::guardian::decision_engine::{
    decide_state as core_decide_state, evaluate as core_evaluate,
    should_flush_dns as core_should_flush_dns, GuardianConfigSnapshot, GuardianTargetState,
};
use rf_proto::{GuardianConfig, GuardianState};

/// 单次决策结果（对外保持与旧实现一致的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardianDecision {
    pub target_state: GuardianState,
    pub should_flush_dns: bool,
    pub reason: String,
}

/// 把（已消毒的）`GuardianConfig` 转成策略引擎所需的中立快照。
fn snapshot(config: &GuardianConfig) -> GuardianConfigSnapshot {
    let sanitized = config.sanitized();
    let enabled = sanitized.enabled_apps();
    GuardianConfigSnapshot::new(
        sanitized.master_enabled,
        enabled.iter().map(|app| app.id.clone()).collect(),
        enabled.iter().map(|app| app.bundle_path.clone()).collect(),
        sanitized.vpn_healthy,
        sanitized.expected_rule_providers_healthy,
        sanitized.transition_blocking,
        sanitized.flush_dns_nonce,
    )
}

fn to_proto_state(state: GuardianTargetState) -> GuardianState {
    match state {
        GuardianTargetState::Paused => GuardianState::Paused,
        GuardianTargetState::YieldedToVpn => GuardianState::YieldedToVpn,
        GuardianTargetState::Blocking => GuardianState::Blocking,
    }
}

fn from_proto_state(state: GuardianState) -> GuardianTargetState {
    match state {
        GuardianState::Paused => GuardianTargetState::Paused,
        GuardianState::YieldedToVpn => GuardianTargetState::YieldedToVpn,
        GuardianState::Blocking => GuardianTargetState::Blocking,
    }
}

/// 基于配置与实时 TUN/VPN 信号计算目标状态（转调 [`rf_core::guardian::decision_engine`]）。
///
/// `live_tun_active` 为 `None` 表示不掌握实时 TUN 信号（Windows 守护不内建 TUN），
/// 此时只看配置里的 `vpn_healthy`。
pub fn decide_state(config: &GuardianConfig, live_tun_active: Option<bool>) -> GuardianState {
    to_proto_state(core_decide_state(&snapshot(config), live_tun_active))
}

/// 判断本次状态/配置变更是否需要刷新系统 DNS 缓存（转调 rf-core 引擎）。
pub fn should_flush_dns(
    previous_state: GuardianState,
    next_state: GuardianState,
    previous_config: Option<&GuardianConfig>,
    next_config: &GuardianConfig,
) -> bool {
    let previous_snapshot = previous_config.map(snapshot);
    core_should_flush_dns(
        from_proto_state(previous_state),
        from_proto_state(next_state),
        previous_snapshot.as_ref(),
        &snapshot(next_config),
    )
}

/// 一步计算目标状态、DNS 刷新决策与原因描述（转调 rf-core 引擎）。
pub fn evaluate(
    previous_state: GuardianState,
    previous_config: Option<&GuardianConfig>,
    next_config: &GuardianConfig,
    live_tun_active: Option<bool>,
) -> GuardianDecision {
    let previous_snapshot = previous_config.map(snapshot);
    let decision = core_evaluate(
        from_proto_state(previous_state),
        previous_snapshot.as_ref(),
        &snapshot(next_config),
        live_tun_active,
    );
    GuardianDecision {
        target_state: to_proto_state(decision.target_state),
        should_flush_dns: decision.should_flush_dns,
        reason: decision.reason,
    }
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
        let off = config(false, vec![app("a", APP)], true, true, false);
        assert!(should_flush_dns(GuardianState::YieldedToVpn, GuardianState::Paused, Some(&base), &off));
        let barrier = config(true, vec![app("a", APP)], true, false, true);
        assert!(should_flush_dns(GuardianState::Blocking, GuardianState::Blocking, Some(&barrier), &healthy()));
        assert!(should_flush_dns(
            GuardianState::YieldedToVpn,
            GuardianState::YieldedToVpn,
            Some(&config(true, vec![app("a", APP), app("b", r"C:\B.exe")], true, true, false)),
            &config(true, vec![app("a", APP)], true, true, false)
        ));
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
        let mut added = healthy();
        added.apps.push(app("b", r"C:\B.exe"));
        assert!(!should_flush_dns(GuardianState::YieldedToVpn, GuardianState::YieldedToVpn, Some(&base), &added));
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
