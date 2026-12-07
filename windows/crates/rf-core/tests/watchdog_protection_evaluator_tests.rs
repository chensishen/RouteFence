//! 移植自 `Tests/RouteGuardTests/ProtectionEvaluatorTests.swift`。

use rf_core::models::{
    AppProtectionBadge, AppSettings, CoreDownAction, HealthStatus, ManagedApp, OutboundSafetyStatus,
    ProtectionState, StatusLightColor,
};
use rf_core::watchdog::protection_evaluator::{
    GuardianStatusView, GuardianViewState, ProtectionEvaluator,
};

// 对应 Swift 测试里带 12 个缺省参数的 `makeHealthyStatus`，参数数目与原结构保持一致。
#[allow(clippy::too_many_arguments)]
fn make_healthy_status(
    core_reachable: bool,
    tun_config_enabled: bool,
    tun_interface_active: bool,
    mode: &str,
    rules_valid: bool,
    rule_validation_issues: &[&str],
    ipv6_enabled: bool,
    dns_respect_rules: bool,
    dns_ipv6_enabled: bool,
    outbound_safety: OutboundSafetyStatus,
    outbound_delay_ms: Option<i64>,
    outbound_delay_error: Option<&str>,
) -> HealthStatus {
    HealthStatus {
        core_reachable,
        tun_config_enabled,
        tun_interface_active,
        tun_addresses: if tun_interface_active {
            vec![String::from("198.18.0.1")]
        } else {
            Vec::new()
        },
        mode: String::from(mode),
        rules_valid,
        rule_validation_issues: rule_validation_issues.iter().map(|s| String::from(*s)).collect(),
        ipv6_enabled,
        dns_respect_rules,
        dns_ipv6_enabled,
        find_process_mode: String::from("always"),
        outbound_safety,
        outbound_delay_ms,
        outbound_delay_error: outbound_delay_error.map(String::from),
        checked_at: 0,
    }
}

/// 对应 Swift 测试里 `makeHealthyStatus()` 的缺省参数（健康状态）。
fn healthy() -> HealthStatus {
    make_healthy_status(
        true,
        true,
        true,
        "rule",
        true,
        &[],
        false,
        true,
        false,
        OutboundSafetyStatus::ValidProxyLeaf,
        Some(42),
        None,
    )
}

fn offline() -> HealthStatus {
    make_healthy_status(
        false,
        false,
        false,
        "rule",
        true,
        &[],
        false,
        true,
        false,
        OutboundSafetyStatus::ValidProxyLeaf,
        Some(42),
        None,
    )
}

fn make_settings(master_enabled: bool, block_all_managed: bool, on_core_down: CoreDownAction) -> AppSettings {
    AppSettings {
        wg_outbound_name: String::from("US-Oregon-WG"),
        on_core_down,
        master_enabled,
        block_all_managed,
        ..AppSettings::default()
    }
}

fn blocking_settings() -> AppSettings {
    make_settings(true, false, CoreDownAction::BlockNetwork)
}

fn make_blocking_guardian(tun_active: bool, routes_installed: bool, last_error: Option<&str>) -> GuardianStatusView {
    GuardianStatusView {
        state: GuardianViewState::Blocking,
        tun_active,
        routes_installed,
        last_error: last_error.map(String::from),
    }
}

fn guardian(state: GuardianViewState) -> Option<GuardianStatusView> {
    Some(GuardianStatusView {
        state,
        ..GuardianStatusView::default()
    })
}

fn chrome() -> ManagedApp {
    ManagedApp::new(
        "",
        "Chrome",
        "com.google.Chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        Vec::new(),
        true,
        true,
        0,
    )
}

#[test]
fn normal_healthy_state_produces_green_light_and_routed_badge() {
    let settings = blocking_settings();
    let eval = ProtectionEvaluator::evaluate(&settings, &healthy(), guardian(GuardianViewState::YieldedToVpn), 0, false, false);

    assert_eq!(eval.state, ProtectionState::Normal);
    assert_eq!(eval.status_light, StatusLightColor::Green);
    assert!(eval.warnings.is_empty());
    assert!(!eval.should_block_line);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, false),
        AppProtectionBadge::Routed
    );
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, true),
        AppProtectionBadge::LineAnomaly
    );
}

#[test]
fn paused_master_switch_yields_yellow_light_and_outside_fence_badge() {
    let settings = make_settings(false, false, CoreDownAction::BlockNetwork);
    let eval = ProtectionEvaluator::evaluate(&settings, &healthy(), guardian(GuardianViewState::Paused), 0, false, false);

    assert_eq!(eval.state, ProtectionState::Paused);
    assert_eq!(eval.status_light, StatusLightColor::Yellow);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, false),
        AppProtectionBadge::OutsideFence
    );
}

#[test]
fn manual_line_close_produces_purple_light_and_fenced_blocked_badge() {
    let settings = make_settings(true, true, CoreDownAction::BlockNetwork);
    let eval = ProtectionEvaluator::evaluate(&settings, &healthy(), guardian(GuardianViewState::YieldedToVpn), 0, false, false);

    assert_eq!(eval.state, ProtectionState::LineManuallyClosed);
    assert_eq!(eval.status_light, StatusLightColor::Purple);
    assert!(eval.should_block_line);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, false),
        AppProtectionBadge::FencedBlocked
    );
}

#[test]
fn non_fatal_warnings_produce_yellow_light_without_blocking_line() {
    let settings = blocking_settings();
    let yielded = guardian(GuardianViewState::YieldedToVpn);

    // 代理叶子节点测速超时：仅告警，不阻断线路
    let delay_timeout = HealthStatus {
        outbound_delay_ms: None,
        outbound_delay_error: Some(String::from("request timeout")),
        ..healthy()
    };
    let eval = ProtectionEvaluator::evaluate(&settings, &delay_timeout, yielded.clone(), 0, false, false);
    assert_eq!(eval.state, ProtectionState::Normal);
    assert_eq!(eval.status_light, StatusLightColor::Yellow);
    assert!(!eval.should_block_line);

    // IPv6 开启 + DNS 未启用 respect-rules
    let leak_risk = HealthStatus {
        ipv6_enabled: true,
        dns_respect_rules: false,
        ..healthy()
    };
    let eval = ProtectionEvaluator::evaluate(&settings, &leak_risk, yielded.clone(), 0, false, false);
    assert_eq!(eval.state, ProtectionState::Normal);
    assert_eq!(eval.status_light, StatusLightColor::Yellow);
    assert!(eval.warnings.len() >= 2);

    // 出站偏离或旁路告警
    let eval = ProtectionEvaluator::evaluate(&settings, &healthy(), yielded, 0, false, true);
    assert_eq!(eval.state, ProtectionState::Normal);
    assert_eq!(eval.status_light, StatusLightColor::Yellow);
}

#[test]
fn unsafe_outbound_triggers_line_down_blocked_with_purple_light() {
    let settings = blocking_settings();
    let unsafe_cases = [
        OutboundSafetyStatus::StrategyGroup {
            name: String::from("Auto"),
            type_: String::from("URLTest"),
        },
        OutboundSafetyStatus::StrategyGroup {
            name: String::from("Proxy"),
            type_: String::from("Selector"),
        },
        OutboundSafetyStatus::BuiltInNonProxy {
            name: String::from("DIRECT"),
            type_: String::from("DIRECT"),
        },
        OutboundSafetyStatus::BuiltInNonProxy {
            name: String::from("REJECT"),
            type_: String::from("REJECT"),
        },
        OutboundSafetyStatus::Missing(String::from("US-Oregon-WG")),
    ];

    for unsafe_case in unsafe_cases {
        let health = HealthStatus {
            outbound_safety: unsafe_case,
            ..healthy()
        };
        let eval = ProtectionEvaluator::evaluate(
            &settings,
            &health,
            guardian(GuardianViewState::YieldedToVpn),
            0,
            false,
            false,
        );
        match &eval.state {
            ProtectionState::LineDownBlocked { reason } => assert!(!reason.is_empty()),
            other => panic!("expected LineDownBlocked, got {other:?}"),
        }
        assert_eq!(eval.status_light, StatusLightColor::Purple);
        assert!(eval.should_block_line);
        assert_eq!(
            ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, false),
            AppProtectionBadge::FencedBlocked
        );
    }
}

#[test]
fn vpn_offline_guardian_blocking_is_purple_not_red() {
    let settings = blocking_settings();
    let eval = ProtectionEvaluator::evaluate(
        &settings,
        &offline(),
        Some(make_blocking_guardian(true, true, None)),
        2,
        false,
        false,
    );

    match &eval.state {
        ProtectionState::VpnOfflineGuardianBlocking { summary } => assert!(summary.contains("VPN 已关")),
        other => panic!("expected VpnOfflineGuardianBlocking, got {other:?}"),
    }
    assert_eq!(eval.status_light, StatusLightColor::Purple);
    assert!(eval.is_guardian_actively_blocking);
    assert!(eval.headline.contains("VPN 已关"));
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval.state, &settings, false),
        AppProtectionBadge::FencedBlocked
    );
}

#[test]
fn protection_failed_red_only_when_guardian_inactive() {
    // 情形 1：守护未授权或 IPC 不可达（None）
    let eval_nil = ProtectionEvaluator::evaluate(&blocking_settings(), &offline(), None, 2, false, false);
    match &eval_nil.state {
        ProtectionState::ProtectionFailed { reasons } => assert!(!reasons.is_empty()),
        other => panic!("expected ProtectionFailed when guardian is nil, got {other:?}"),
    }
    assert_eq!(eval_nil.status_light, StatusLightColor::Red);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &eval_nil.state, &blocking_settings(), false),
        AppProtectionBadge::LineAnomaly
    );

    // 情形 2：策略为「仅断开连接」
    let eval_disconnect_only = ProtectionEvaluator::evaluate(
        &make_settings(true, false, CoreDownAction::DisconnectOnly),
        &offline(),
        Some(make_blocking_guardian(true, true, None)),
        2,
        false,
        false,
    );
    assert!(matches!(eval_disconnect_only.state, ProtectionState::ProtectionFailed { .. }));
    assert_eq!(eval_disconnect_only.status_light, StatusLightColor::Red);

    // 情形 3：守护上报 blocking，但 TUN 或路由未就绪
    let eval_fail_safe = ProtectionEvaluator::evaluate(
        &blocking_settings(),
        &offline(),
        Some(make_blocking_guardian(false, false, Some("TUN 启动失败"))),
        2,
        false,
        false,
    );
    assert!(matches!(eval_fail_safe.state, ProtectionState::ProtectionFailed { .. }));
    assert_eq!(eval_fail_safe.status_light, StatusLightColor::Red);
    assert!(!eval_fail_safe.is_guardian_actively_blocking);
}

#[test]
fn distinguishes_vpn_active_rules_invalid_from_vpn_offline() {
    let settings = blocking_settings();

    // VPN 已开，模式切到 Direct，守护正在阻断 -> 紫色
    let direct_mode = HealthStatus {
        mode: String::from("direct"),
        ..healthy()
    };
    let direct_with_guardian = ProtectionEvaluator::evaluate(
        &settings,
        &direct_mode,
        Some(make_blocking_guardian(true, true, None)),
        0,
        false,
        false,
    );
    match &direct_with_guardian.state {
        ProtectionState::VpnActiveRulesInvalid { reasons, guardian_blocking } => {
            assert!(*guardian_blocking);
            assert!(reasons.iter().any(|r| r.contains("Rule")));
        }
        other => panic!("expected VpnActiveRulesInvalid(guardian_blocking: true), got {other:?}"),
    }
    assert_eq!(direct_with_guardian.status_light, StatusLightColor::Purple);
    assert!(direct_with_guardian.headline.contains("VPN 已开 · 规则未生效"));
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &direct_with_guardian.state, &settings, false),
        AppProtectionBadge::FencedBlocked
    );

    // VPN 已开，规则缺失，守护未接管 -> 红色
    let missing_rules = make_healthy_status(
        true,
        true,
        true,
        "rule",
        false,
        &["缺少置顶阻断规则：RULE-SET,managed-apps-block,REJECT"],
        false,
        true,
        false,
        OutboundSafetyStatus::ValidProxyLeaf,
        Some(42),
        None,
    );
    let missing_rules_no_guardian = ProtectionEvaluator::evaluate(&settings, &missing_rules, None, 0, false, false);
    match &missing_rules_no_guardian.state {
        ProtectionState::VpnActiveRulesInvalid { reasons, guardian_blocking } => {
            assert!(!*guardian_blocking);
            assert!(reasons.iter().any(|r| r.contains("managed-apps-block")));
        }
        other => panic!("expected VpnActiveRulesInvalid(guardian_blocking: false), got {other:?}"),
    }
    assert_eq!(missing_rules_no_guardian.status_light, StatusLightColor::Red);
    assert!(missing_rules_no_guardian.headline.contains("VPN 已开 · 规则未生效"));
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &missing_rules_no_guardian.state, &settings, false),
        AppProtectionBadge::LineAnomaly
    );
}

#[test]
fn consecutive_core_failure_threshold() {
    let transient = HealthStatus {
        core_reachable: false,
        tun_config_enabled: true,
        tun_interface_active: true,
        ..healthy()
    };

    // 第 1 次失败：尚未判定内核失联
    let first = ProtectionEvaluator::evaluate(&blocking_settings(), &transient, None, 1, false, false);
    assert!(!first.is_core_considered_down);
    assert_eq!(first.state, ProtectionState::Normal);
    assert_eq!(first.status_light, StatusLightColor::Yellow);

    // 连续第 2 次失败：判定内核失联
    let second = ProtectionEvaluator::evaluate(&blocking_settings(), &transient, None, 2, false, false);
    assert!(second.is_core_considered_down);
    assert!(matches!(second.state, ProtectionState::ProtectionFailed { .. }));
    assert_eq!(second.status_light, StatusLightColor::Red);
}

#[test]
fn app_badge_mapping_and_no_frozen_badge() {
    let settings = blocking_settings();
    let enabled_app = chrome();
    let disabled_app = ManagedApp::new(
        "",
        "Safari",
        "com.apple.Safari",
        r"C:\Program Files\Safari\Safari.exe",
        Vec::new(),
        false,
        true,
        0,
    );

    let badge = |app: &ManagedApp, state: &ProtectionState, anomaly: bool| {
        ProtectionEvaluator::app_badge(app, state, &settings, anomaly)
    };
    assert_eq!(badge(&enabled_app, &ProtectionState::Normal, false), AppProtectionBadge::Routed);
    assert_eq!(
        serde_json::to_string(&AppProtectionBadge::Routed).unwrap(),
        "\"专线通行\""
    );
    assert_eq!(
        badge(&enabled_app, &ProtectionState::LineManuallyClosed, false),
        AppProtectionBadge::FencedBlocked
    );
    assert_eq!(
        serde_json::to_string(&AppProtectionBadge::FencedBlocked).unwrap(),
        "\"围栏封闭\""
    );
    assert_eq!(
        badge(&disabled_app, &ProtectionState::LineManuallyClosed, false),
        AppProtectionBadge::OutsideFence
    );
    assert_eq!(
        serde_json::to_string(&AppProtectionBadge::OutsideFence).unwrap(),
        "\"已移出围栏\""
    );
    assert_eq!(
        badge(&disabled_app, &ProtectionState::Normal, false),
        AppProtectionBadge::OutsideFence
    );
    assert_eq!(
        badge(&enabled_app, &ProtectionState::Normal, true),
        AppProtectionBadge::LineAnomaly
    );
    assert_eq!(
        serde_json::to_string(&AppProtectionBadge::LineAnomaly).unwrap(),
        "\"线路异常\""
    );
}

#[test]
fn current_client_tun_disabled_with_foreign_tun_is_offline_never_green() {
    let settings = blocking_settings();
    let foreign_tun = HealthStatus {
        tun_config_enabled: false,
        ..healthy()
    };

    assert!(!foreign_tun.is_effective_tun_active());
    assert!(!foreign_tun.is_vpn_active());
    assert!(!foreign_tun.is_fully_protected());

    // 守护正在阻断 -> 紫色（VPN 离线），绝不绿色
    let with_guardian = ProtectionEvaluator::evaluate(
        &settings,
        &foreign_tun,
        Some(make_blocking_guardian(true, true, None)),
        0,
        false,
        false,
    );
    match &with_guardian.state {
        ProtectionState::VpnOfflineGuardianBlocking { summary } => {
            assert!(summary.contains("tun.enable=false"))
        }
        other => panic!("expected VpnOfflineGuardianBlocking when tunConfigEnabled=false, got {other:?}"),
    }
    assert_eq!(with_guardian.status_light, StatusLightColor::Purple);
    assert_ne!(with_guardian.status_light, StatusLightColor::Green);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &with_guardian.state, &settings, false),
        AppProtectionBadge::FencedBlocked
    );

    // 守护未接管 -> 红色（保护失效），绝不绿色
    let without_guardian = ProtectionEvaluator::evaluate(&settings, &foreign_tun, None, 0, false, false);
    match &without_guardian.state {
        ProtectionState::ProtectionFailed { reasons } => {
            assert!(reasons.iter().any(|r| r.contains("tun.enable=false")))
        }
        other => panic!("expected ProtectionFailed when tunConfigEnabled=false and guardian is inactive, got {other:?}"),
    }
    assert_eq!(without_guardian.status_light, StatusLightColor::Red);
    assert_ne!(without_guardian.status_light, StatusLightColor::Green);
    assert_eq!(
        ProtectionEvaluator::app_badge(&chrome(), &without_guardian.state, &settings, false),
        AppProtectionBadge::LineAnomaly
    );
}

#[test]
fn guardian_not_blocking_reason_precision() {
    let missing_rules = make_healthy_status(
        true,
        true,
        true,
        "rule",
        false,
        &["缺少置顶专线规则：RULE-SET,managed-apps,AWS-Stockholm-Reality"],
        false,
        true,
        false,
        OutboundSafetyStatus::ValidProxyLeaf,
        Some(42),
        None,
    );

    // 1. 守护状态未知 -> 未授权或 IPC 不可达
    let nil_eval = ProtectionEvaluator::evaluate(&blocking_settings(), &missing_rules, None, 0, false, false);
    match &nil_eval.state {
        ProtectionState::VpnActiveRulesInvalid { reasons, guardian_blocking } => {
            assert!(!*guardian_blocking);
            assert!(reasons.iter().any(|r| r.contains("内置断网守护未授权或 IPC 不可达")));
            assert!(nil_eval.detail.contains("未授权或 IPC 不可达"));
        }
        other => panic!("expected VpnActiveRulesInvalid when guardianStatus is nil, got {other:?}"),
    }

    // 2. 守护上报 lastError -> 文案原样带出该错误
    let daemon_error = "Failed to install override routes";
    let error_eval = ProtectionEvaluator::evaluate(
        &blocking_settings(),
        &missing_rules,
        Some(GuardianStatusView {
            state: GuardianViewState::Paused,
            last_error: Some(String::from(daemon_error)),
            ..GuardianStatusView::default()
        }),
        0,
        false,
        false,
    );
    match &error_eval.state {
        ProtectionState::VpnActiveRulesInvalid { reasons, guardian_blocking } => {
            assert!(!*guardian_blocking);
            assert!(reasons.iter().any(|r| r.contains(daemon_error)));
            assert!(error_eval.detail.contains(daemon_error));
        }
        other => panic!("expected VpnActiveRulesInvalid when guardian has lastError, got {other:?}"),
    }

    // 3. 策略为「仅断开连接」
    let disconnect_eval = ProtectionEvaluator::evaluate(
        &make_settings(true, false, CoreDownAction::DisconnectOnly),
        &missing_rules,
        Some(make_blocking_guardian(true, true, None)),
        0,
        false,
        false,
    );
    match &disconnect_eval.state {
        ProtectionState::VpnActiveRulesInvalid { reasons, guardian_blocking } => {
            assert!(!*guardian_blocking);
            assert!(reasons.iter().any(|r| r.contains("仅断开连接")));
            assert!(disconnect_eval.detail.contains("仅断开连接"));
        }
        other => panic!("expected VpnActiveRulesInvalid for disconnectOnly, got {other:?}"),
    }

    // 4. 暂停 / 尚未切入阻断且无错误 -> 精确的状态描述
    let paused_eval = ProtectionEvaluator::evaluate(
        &blocking_settings(),
        &missing_rules,
        guardian(GuardianViewState::Paused),
        0,
        false,
        false,
    );
    assert!(paused_eval.detail.contains("内置断网守护处于暂停状态"));

    let yielded_eval = ProtectionEvaluator::evaluate(
        &blocking_settings(),
        &missing_rules,
        guardian(GuardianViewState::YieldedToVpn),
        0,
        false,
        false,
    );
    assert!(yielded_eval.detail.contains("内置断网守护尚未切入阻断状态"));
}
