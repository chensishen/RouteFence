//! 状态灯评估与显示映射的单元测试。

use rf_core::models::{
    AlertType, AppProtectionBadge, AppSettings, CoreDownAction, HealthStatus, ManagedApp,
    OutboundSafetyStatus, StatusLightColor,
};
use rf_proto::{GuardianState, GuardianStatus};

use super::protection::*;
use crate::integration::LiveVPNStatus;

/// 一切正常的输入：VPN 与 TUN 活跃、Rule 模式、规则有效、出站合规。
fn healthy_inputs<'a>(
    settings: &'a AppSettings,
    health: &'a HealthStatus,
    guardian: Option<&'a GuardianStatus>,
    live: &'a LiveVPNStatus,
) -> ProtectionInputs<'a> {
    ProtectionInputs {
        settings,
        health,
        guardian_status: guardian,
        live,
        smart_node_unsafe_selection: false,
        transition_blocking: false,
        has_off_route_or_bypass_alert: false,
    }
}

fn healthy_health() -> HealthStatus {
    HealthStatus {
        core_reachable: true,
        tun_config_enabled: true,
        tun_interface_active: true,
        mode: String::from("rule"),
        rules_valid: true,
        dns_respect_rules: true,
        outbound_safety: OutboundSafetyStatus::ValidProxyLeaf,
        ..HealthStatus::default()
    }
}

fn blocking_guardian() -> GuardianStatus {
    GuardianStatus {
        state: GuardianState::Blocking,
        tun_active: true,
        ..GuardianStatus::new()
    }
}

fn light_of(inputs: &ProtectionInputs<'_>) -> StatusLightColor {
    evaluate(inputs).status_light
}

#[test]
fn normal_without_warnings_is_green() {
    let settings = AppSettings::default();
    let health = healthy_health();
    let live = LiveVPNStatus::default();
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));

    assert_eq!(result.state, ProtectionState::Normal);
    assert_eq!(result.status_light, StatusLightColor::Green);
    assert_eq!(result.headline, "专线通行");
    assert_eq!(summary_headline(&result), "专线运行正常");
}

#[test]
fn paused_is_yellow() {
    let settings = AppSettings { master_enabled: false, ..AppSettings::default() };
    let health = healthy_health();
    let live = LiveVPNStatus::default();
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));

    assert_eq!(result.state, ProtectionState::Paused);
    assert_eq!(result.status_light, StatusLightColor::Yellow);
    assert_eq!(result.headline, "围栏已暂停");
    assert_eq!(summary_headline(&result), "围栏已暂停");
}

#[test]
fn warnings_turn_normal_into_yellow() {
    let settings = AppSettings::default();
    let mut health = healthy_health();
    health.ipv6_enabled = true;
    let live = LiveVPNStatus::default();

    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));
    assert_eq!(result.state, ProtectionState::Normal);
    assert_eq!(result.status_light, StatusLightColor::Yellow);
    assert_eq!(summary_headline(&result), "专线运行正常（有告警）");

    let health = healthy_health();
    let mut inputs = healthy_inputs(&settings, &health, None, &live);
    inputs.has_off_route_or_bypass_alert = true;
    assert_eq!(light_of(&inputs), StatusLightColor::Yellow);
}

#[test]
fn manually_closed_line_is_purple() {
    let settings = AppSettings { block_all_managed: true, ..AppSettings::default() };
    let health = healthy_health();
    let live = LiveVPNStatus::default();
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));

    assert_eq!(result.state, ProtectionState::LineManuallyClosed);
    assert_eq!(result.status_light, StatusLightColor::Purple);
    assert!(result.should_block_line);
    assert_eq!(summary_headline(&result), "专属线路已关");
}

#[test]
fn unsafe_outbound_or_blocked_line_is_purple() {
    let settings = AppSettings::default();
    let mut health = healthy_health();
    health.outbound_safety = OutboundSafetyStatus::NotConfigured;
    let live = LiveVPNStatus::default();
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));
    assert_eq!(result.state, ProtectionState::LineDownBlocked { reason: String::from("尚未指定专属代理出站") });
    assert_eq!(result.status_light, StatusLightColor::Purple);

    let health = healthy_health();
    let live = LiveVPNStatus { line_down_blocked: true, ..LiveVPNStatus::default() };
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));
    assert!(matches!(result.state, ProtectionState::LineDownBlocked { .. }));
    assert_eq!(summary_headline(&result), "出站不合规 · 围栏封闭中");

    let live = LiveVPNStatus::default();
    let mut inputs = healthy_inputs(&settings, &health, None, &live);
    inputs.transition_blocking = true;
    assert_eq!(light_of(&inputs), StatusLightColor::Purple);
}

#[test]
fn vpn_offline_is_purple_only_when_guardian_blocks() {
    let settings = AppSettings::default();
    let health = HealthStatus::default();
    let live = LiveVPNStatus { consecutive_core_failures: 2, ..LiveVPNStatus::default() };

    let with_guardian = blocking_guardian();
    let result = evaluate(&healthy_inputs(&settings, &health, Some(&with_guardian), &live));
    assert!(matches!(result.state, ProtectionState::VpnOfflineGuardianBlocking { .. }));
    assert_eq!(result.status_light, StatusLightColor::Purple);
    assert_eq!(summary_headline(&result), "VPN 已关 · 围栏封闭中");

    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));
    assert!(matches!(result.state, ProtectionState::ProtectionFailed { .. }));
    assert_eq!(result.status_light, StatusLightColor::Red);
    assert_eq!(summary_headline(&result), "保护失效");
}

#[test]
fn single_probe_failure_is_not_treated_as_offline() {
    let settings = AppSettings::default();
    let mut health = healthy_health();
    health.core_reachable = false;
    let live = LiveVPNStatus { consecutive_core_failures: 1, ..LiveVPNStatus::default() };
    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));

    assert_eq!(result.status_light, StatusLightColor::Yellow);
    assert_eq!(result.warnings.len(), 1);
}

#[test]
fn invalid_rules_with_vpn_on_depends_on_guardian() {
    let settings = AppSettings::default();
    let mut health = healthy_health();
    health.rules_valid = false;
    let live = LiveVPNStatus::default();

    let result = evaluate(&healthy_inputs(&settings, &health, None, &live));
    assert!(matches!(
        result.state,
        ProtectionState::VpnActiveRulesInvalid { guardian_blocking: false, .. }
    ));
    assert_eq!(result.status_light, StatusLightColor::Red);
    assert_eq!(summary_headline(&result), "VPN 已开 · 规则未生效");

    let guardian = blocking_guardian();
    let result = evaluate(&healthy_inputs(&settings, &health, Some(&guardian), &live));
    assert_eq!(result.status_light, StatusLightColor::Purple);
    assert_eq!(summary_headline(&result), "VPN 已开 · 规则未生效（围栏封闭中）");
}

#[test]
fn disconnect_only_policy_never_counts_guardian_as_blocking() {
    let settings = AppSettings { on_core_down: CoreDownAction::DisconnectOnly, ..AppSettings::default() };
    let health = HealthStatus::default();
    let live = LiveVPNStatus::default();
    let guardian = blocking_guardian();

    let result = evaluate(&healthy_inputs(&settings, &health, Some(&guardian), &live));
    assert_eq!(result.status_light, StatusLightColor::Red);
    assert!(result.detail.contains("仅断开连接"));
}

#[test]
fn badges_follow_protection_state() {
    let settings = AppSettings::default();
    let app = ManagedApp::new("1", "a", "a", r"C:\App\a.exe", vec![], true, true, 0);

    assert_eq!(app_badge(&app, &ProtectionState::Normal, &settings, false), AppProtectionBadge::Routed);
    assert_eq!(app_badge(&app, &ProtectionState::Normal, &settings, true), AppProtectionBadge::LineAnomaly);
    assert_eq!(
        app_badge(&app, &ProtectionState::LineManuallyClosed, &settings, false),
        AppProtectionBadge::FencedBlocked
    );
    assert_eq!(
        app_badge(
            &app,
            &ProtectionState::VpnActiveRulesInvalid { reasons: vec![], guardian_blocking: false },
            &settings,
            false
        ),
        AppProtectionBadge::LineAnomaly
    );
    assert_eq!(app_badge(&app, &ProtectionState::Paused, &settings, false), AppProtectionBadge::OutsideFence);

    let disabled = ManagedApp::new("1", "a", "a", r"C:\App\a.exe", vec![], false, true, 0);
    assert_eq!(app_badge(&disabled, &ProtectionState::Normal, &settings, false), AppProtectionBadge::OutsideFence);
}

#[test]
fn every_light_and_badge_has_display_text() {
    let colors = [
        StatusLightColor::Green,
        StatusLightColor::Purple,
        StatusLightColor::Yellow,
        StatusLightColor::Red,
    ];
    let names = ["绿灯", "紫灯", "橙灯", "红灯"];
    for (color, name) in colors.iter().zip(names) {
        assert_eq!(status_light_name(*color), name);
        assert_ne!(status_light_rgb(*color), [0, 0, 0]);
    }

    let badges = [
        AppProtectionBadge::Routed,
        AppProtectionBadge::FencedBlocked,
        AppProtectionBadge::OutsideFence,
        AppProtectionBadge::LineAnomaly,
    ];
    let labels = ["专线通行", "围栏封闭", "已移出围栏", "线路异常"];
    for (badge, label) in badges.iter().zip(labels) {
        assert_eq!(badge_label(*badge), label);
        badge_rgb(*badge);
    }
}

#[test]
fn alert_severity_matches_macos_grouping() {
    assert_eq!(alert_severity(AlertType::OffRoute), AlertSeverity::Red);
    assert_eq!(alert_severity(AlertType::EgressMismatch), AlertSeverity::Red);
    assert_eq!(alert_severity(AlertType::CoreDown), AlertSeverity::Purple);
    assert_eq!(alert_severity(AlertType::TunOff), AlertSeverity::Purple);
    assert_eq!(alert_severity(AlertType::BypassSuspected), AlertSeverity::Orange);
    assert_eq!(alert_severity(AlertType::DnsLeakRisk), AlertSeverity::Orange);
}
