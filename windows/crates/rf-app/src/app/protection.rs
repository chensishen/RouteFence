//! 保护状态的评估与显示映射。
//!
//! 状态灯的评估逻辑移植自 macOS 版 `ProtectionEvaluator`（纯函数、确定性）。界面通过
//! [`evaluate`] 的结果经 [`status_light_rgb`]、[`summary_headline`] 等映射为显示内容。

use rf_core::models::{
    AlertType, AppProtectionBadge, AppSettings, HealthStatus, ManagedApp, StatusLightColor,
};
use rf_proto::GuardianStatus;

use crate::integration::LiveVPNStatus;

/// 连续探测失败达到该次数才判定内核失联，防止单次抖动误报。
pub const CORE_DOWN_FAILURE_THRESHOLD: u32 = 2;

/// 保护状态（对应 macOS 版 `ProtectionState`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionState {
    Normal,
    Paused,
    LineManuallyClosed,
    LineDownBlocked { reason: String },
    VpnOfflineGuardianBlocking { summary: String },
    VpnActiveRulesInvalid { reasons: Vec<String>, guardian_blocking: bool },
    ProtectionFailed { reasons: Vec<String> },
}

/// 一次保护状态评估的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectionEvaluation {
    pub state: ProtectionState,
    pub status_light: StatusLightColor,
    pub headline: String,
    pub detail: String,
    pub warnings: Vec<String>,
    pub should_block_line: bool,
    pub is_core_considered_down: bool,
    pub is_guardian_actively_blocking: bool,
}

/// 评估所用的完整输入。
#[derive(Debug, Clone)]
pub struct ProtectionInputs<'a> {
    pub settings: &'a AppSettings,
    pub health: &'a HealthStatus,
    pub guardian_status: Option<&'a GuardianStatus>,
    pub live: &'a LiveVPNStatus,
    /// Clash 当前选中的节点不合规，应用层已主动封闭线路。
    pub smart_node_unsafe_selection: bool,
    /// 应用层正在执行切换保护屏障。
    pub transition_blocking: bool,
    pub has_off_route_or_bypass_alert: bool,
}

/// Windows 版守护进程没有拆分路由：只要处于阻断状态且 TUN 就绪即视为正在阻断。
fn is_guardian_actively_blocking(
    guardian_status: Option<&GuardianStatus>,
    settings: &AppSettings,
) -> bool {
    if settings.on_core_down != rf_core::models::CoreDownAction::BlockNetwork {
        return false;
    }
    guardian_status.is_some_and(|status| {
        status.state == rf_proto::GuardianState::Blocking && status.tun_active
    })
}

fn guardian_not_blocking_reason(
    guardian_status: Option<&GuardianStatus>,
    settings: &AppSettings,
) -> String {
    use rf_proto::GuardianState;
    if settings.on_core_down != rf_core::models::CoreDownAction::BlockNetwork {
        return String::from("当前策略为「仅断开连接」，未启用内置断网守护");
    }
    let Some(status) = guardian_status else {
        return String::from("内置断网守护未授权或 IPC 不可达");
    };
    let trimmed_error = status.last_error.as_deref().unwrap_or("").trim();
    if !trimmed_error.is_empty() {
        return format!("内置断网守护异常（{trimmed_error}）");
    }
    match status.state {
        GuardianState::Paused => String::from("内置断网守护处于暂停状态"),
        GuardianState::YieldedToVpn => String::from("内置断网守护尚未切入阻断状态"),
        GuardianState::Blocking => {
            if !status.tun_active {
                return String::from("内置断网守护 TUN 未就绪");
            }
            String::from("内置断网守护当前状态为 blocking，未执行阻断")
        }
    }
}

/// 评估当前整体围栏保护状态与状态灯颜色。
pub fn evaluate(inputs: &ProtectionInputs<'_>) -> ProtectionEvaluation {
    let ProtectionInputs {
        settings,
        health,
        guardian_status,
        live,
        ..
    } = inputs;

    let guardian_blocking = is_guardian_actively_blocking(*guardian_status, settings);
    let failures = live.consecutive_core_failures;
    let core_down = !health.core_reachable && failures >= CORE_DOWN_FAILURE_THRESHOLD;
    let effective_core_reachable =
        health.core_reachable || failures < CORE_DOWN_FAILURE_THRESHOLD;

    // 1. 围栏总开关关闭 -> 暂停（橙灯）
    if !settings.master_enabled {
        return ProtectionEvaluation {
            state: ProtectionState::Paused,
            status_light: StatusLightColor::Yellow,
            headline: String::from("围栏已暂停"),
            detail: String::from("围栏总开关已关闭，所有应用均按默认网络通行。"),
            warnings: Vec::new(),
            should_block_line: false,
            is_core_considered_down: core_down,
            is_guardian_actively_blocking: false,
        };
    }

    // 2. VPN 离线：内核连续失联、TUN 网卡未激活，或当前客户端已关闭 TUN
    let current_client_tun_disabled = health.core_reachable && !health.tun_config_enabled;
    if !effective_core_reachable || !health.tun_interface_active || current_client_tun_disabled {
        let mut reasons = Vec::new();
        if !effective_core_reachable {
            reasons.push(format!("Clash 内核失联（连续 {failures} 次探测失败）"));
        }
        if current_client_tun_disabled {
            reasons.push(String::from("当前 Clash 客户端已关闭 TUN 模式（tun.enable=false）"));
        }
        if !health.tun_interface_active {
            reasons.push(String::from("未检测到活跃的 VPN TUN 网卡"));
        }

        if guardian_blocking {
            let summary = format!("VPN 已关 · 围栏封闭中（{}）", reasons.join("；"));
            return ProtectionEvaluation {
                state: ProtectionState::VpnOfflineGuardianBlocking { summary: summary.clone() },
                status_light: StatusLightColor::Purple,
                headline: String::from("VPN 已关 · 围栏封闭中"),
                detail: summary,
                warnings: Vec::new(),
                should_block_line: false,
                is_core_considered_down: core_down,
                is_guardian_actively_blocking: true,
            };
        }
        reasons.push(guardian_not_blocking_reason(*guardian_status, settings));
        return ProtectionEvaluation {
            detail: reasons.join("；"),
            state: ProtectionState::ProtectionFailed { reasons },
            status_light: StatusLightColor::Red,
            headline: String::from("保护失效"),
            warnings: Vec::new(),
            should_block_line: false,
            is_core_considered_down: core_down,
            is_guardian_actively_blocking: false,
        };
    }

    // 3. VPN 已开启，但模式非 Rule 或置顶规则未生效
    if !health.is_rule_mode() || !health.rules_valid {
        let mut reasons = Vec::new();
        if !health.is_rule_mode() {
            let mode = if health.mode.is_empty() { "未知" } else { &health.mode };
            reasons.push(format!("Clash 当前模式为 {mode}（必须为 Rule 模式）"));
        }
        if !health.rules_valid {
            if health.rule_validation_issues.is_empty() {
                reasons.push(String::from("围栏置顶规则未生效"));
            } else {
                reasons.extend(health.rule_validation_issues.iter().cloned());
            }
        }
        if !guardian_blocking {
            reasons.push(guardian_not_blocking_reason(*guardian_status, settings));
        }

        let headline = if guardian_blocking {
            String::from("VPN 已开 · 规则未生效（围栏封闭中）")
        } else {
            String::from("VPN 已开 · 规则未生效")
        };
        return ProtectionEvaluation {
            state: ProtectionState::VpnActiveRulesInvalid {
                reasons: reasons.clone(),
                guardian_blocking,
            },
            status_light: if guardian_blocking {
                StatusLightColor::Purple
            } else {
                StatusLightColor::Red
            },
            headline,
            detail: reasons.join("；"),
            warnings: Vec::new(),
            should_block_line: false,
            is_core_considered_down: false,
            is_guardian_actively_blocking: guardian_blocking,
        };
    }
    evaluate_line_or_normal(inputs, guardian_blocking)
}

/// 第 4 到第 6 步：线路手动关闭、出站不合规或正常运行（含非致命告警）。
fn evaluate_line_or_normal(
    inputs: &ProtectionInputs<'_>,
    guardian_blocking: bool,
) -> ProtectionEvaluation {
    let ProtectionInputs {
        settings,
        health,
        live,
        smart_node_unsafe_selection,
        transition_blocking,
        has_off_route_or_bypass_alert,
        ..
    } = inputs;

    // 4. 手动关闭专属线路 -> 紫灯围栏封闭
    if settings.block_all_managed {
        return ProtectionEvaluation {
            state: ProtectionState::LineManuallyClosed,
            status_light: StatusLightColor::Purple,
            headline: String::from("专属线路已关闭 · 围栏封闭中"),
            detail: String::from("全部围栏内应用已切入 managed-apps-block → REJECT，绝不回退本地直连。"),
            warnings: Vec::new(),
            should_block_line: true,
            is_core_considered_down: false,
            is_guardian_actively_blocking: guardian_blocking,
        };
    }

    // 5. 出站不合规（策略组 / 内建伪出站 / 缺失）、线路已被自动封闭，或切换保护屏障激活中
    let outbound_unsafe = !health.outbound_safety.is_valid();
    let line_blocked = live.line_down_blocked || *smart_node_unsafe_selection || *transition_blocking;
    if outbound_unsafe || line_blocked {
        let reason = if *transition_blocking {
            String::from("正在安全切换线路，围栏封闭保护中")
        } else if *smart_node_unsafe_selection {
            String::from("Clash 当前切至内建非代理节点，已自动封闭")
        } else if outbound_unsafe {
            health.outbound_safety.summary()
        } else {
            String::from("专属线路异常，已自动切入围栏封闭（REJECT）")
        };
        return ProtectionEvaluation {
            state: ProtectionState::LineDownBlocked { reason: reason.clone() },
            status_light: StatusLightColor::Purple,
            headline: String::from("出站不合规 · 围栏封闭中"),
            detail: reason,
            warnings: Vec::new(),
            should_block_line: true,
            is_core_considered_down: false,
            is_guardian_actively_blocking: guardian_blocking,
        };
    }

    // 6. 正常运行（专线通行），汇总非致命告警
    let mut warnings = Vec::new();
    if !health.core_reachable && live.consecutive_core_failures > 0 {
        warnings.push(format!(
            "Clash 控制口瞬时探测失败（第 {} 次），等待重试确认",
            live.consecutive_core_failures
        ));
    }
    if health.ipv6_enabled || health.dns_ipv6_enabled {
        warnings.push(String::from("IPv6 未关闭，存在直连泄漏风险"));
    }
    if !health.dns_respect_rules {
        warnings.push(String::from("DNS 未启用 respect-rules，存在 DNS 泄漏风险"));
    }
    if let Some(error) = health.outbound_delay_error.as_deref().filter(|e| !e.is_empty()) {
        warnings.push(format!("代理叶子节点延迟探测超时：{error}"));
    }
    if *has_off_route_or_bypass_alert {
        warnings.push(String::from("检测到出站偏离或疑似旁路直连告警"));
    }

    let has_any_warning = *has_off_route_or_bypass_alert || !warnings.is_empty();
    ProtectionEvaluation {
        state: ProtectionState::Normal,
        status_light: if has_any_warning {
            StatusLightColor::Yellow
        } else {
            StatusLightColor::Green
        },
        headline: if has_any_warning {
            String::from("专线通行（存在告警）")
        } else {
            String::from("专线通行")
        },
        detail: if warnings.is_empty() {
            String::from("围栏内应用正经由指定专属代理线路通行。")
        } else {
            warnings.join("；")
        },
        warnings,
        should_block_line: false,
        is_core_considered_down: false,
        is_guardian_actively_blocking: false,
    }
}

/// 计算单个围栏内应用的状态徽章（只有四种，没有"已冻结"）。
pub fn app_badge(
    app: &ManagedApp,
    state: &ProtectionState,
    settings: &AppSettings,
    has_app_anomaly: bool,
) -> AppProtectionBadge {
    use AppProtectionBadge::*;
    if !settings.master_enabled || !app.enabled {
        return OutsideFence;
    }
    match state {
        ProtectionState::Paused => OutsideFence,
        ProtectionState::LineManuallyClosed
        | ProtectionState::LineDownBlocked { .. }
        | ProtectionState::VpnOfflineGuardianBlocking { .. } => FencedBlocked,
        ProtectionState::VpnActiveRulesInvalid { guardian_blocking, .. } => {
            if *guardian_blocking {
                FencedBlocked
            } else {
                LineAnomaly
            }
        }
        ProtectionState::ProtectionFailed { .. } => LineAnomaly,
        ProtectionState::Normal => {
            if has_app_anomaly {
                LineAnomaly
            } else {
                Routed
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 显示映射
// ---------------------------------------------------------------------------

/// 状态灯在界面上的 RGB 颜色。
///
/// 颜色与 README"保护状态灯说明"一一对应：绿 = 专线通行，紫 = 围栏封闭中，
/// 橙 = 已暂停或存在告警，红 = 保护失效。
pub fn status_light_rgb(color: StatusLightColor) -> [u8; 3] {
    match color {
        StatusLightColor::Green => [52, 199, 89],
        StatusLightColor::Purple => [175, 82, 222],
        StatusLightColor::Yellow => [255, 149, 0],
        StatusLightColor::Red => [255, 59, 48],
    }
}

/// 状态灯的中文名称。
pub fn status_light_name(color: StatusLightColor) -> &'static str {
    match color {
        StatusLightColor::Green => "绿灯",
        StatusLightColor::Purple => "紫灯",
        StatusLightColor::Yellow => "橙灯",
        StatusLightColor::Red => "红灯",
    }
}

/// 托盘图标与侧边栏使用的简短标题（对应 macOS 版 `menuBarSummaryHeadline`）。
pub fn summary_headline(evaluation: &ProtectionEvaluation) -> String {
    match &evaluation.state {
        ProtectionState::Normal => {
            if evaluation.warnings.is_empty() {
                String::from("专线运行正常")
            } else {
                String::from("专线运行正常（有告警）")
            }
        }
        ProtectionState::Paused => String::from("围栏已暂停"),
        ProtectionState::LineManuallyClosed => String::from("专属线路已关"),
        ProtectionState::LineDownBlocked { .. } => String::from("出站不合规 · 围栏封闭中"),
        ProtectionState::VpnOfflineGuardianBlocking { .. } => {
            String::from("VPN 已关 · 围栏封闭中")
        }
        ProtectionState::VpnActiveRulesInvalid { guardian_blocking, .. } => {
            if *guardian_blocking {
                String::from("VPN 已开 · 规则未生效（围栏封闭中）")
            } else {
                String::from("VPN 已开 · 规则未生效")
            }
        }
        ProtectionState::ProtectionFailed { .. } => String::from("保护失效"),
    }
}

/// 告警在界面上的颜色等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertSeverity {
    Red,
    Purple,
    Orange,
}

/// 告警类型对应的颜色等级。
pub fn alert_severity(alert_type: AlertType) -> AlertSeverity {
    use AlertType::*;
    match alert_type {
        OffRoute | OutboundFallback | EgressMismatch => AlertSeverity::Red,
        CoreDown | RuleMissing | TunOff => AlertSeverity::Purple,
        BypassSuspected | Ipv6Enabled | DnsLeakRisk => AlertSeverity::Orange,
    }
}

/// 告警等级的 RGB 颜色。
pub fn alert_severity_rgb(severity: AlertSeverity) -> [u8; 3] {
    match severity {
        AlertSeverity::Red => [255, 59, 48],
        AlertSeverity::Purple => [175, 82, 222],
        AlertSeverity::Orange => [255, 149, 0],
    }
}

/// 应用徽章的 RGB 颜色。
pub fn badge_rgb(badge: AppProtectionBadge) -> [u8; 3] {
    match badge {
        AppProtectionBadge::Routed => [52, 199, 89],
        AppProtectionBadge::FencedBlocked => [175, 82, 222],
        AppProtectionBadge::OutsideFence => [142, 142, 147],
        AppProtectionBadge::LineAnomaly => [255, 149, 0],
    }
}

/// 应用徽章的说明文字。
pub fn badge_label(badge: AppProtectionBadge) -> &'static str {
    match badge {
        AppProtectionBadge::Routed => "专线通行",
        AppProtectionBadge::FencedBlocked => "围栏封闭",
        AppProtectionBadge::OutsideFence => "已移出围栏",
        AppProtectionBadge::LineAnomaly => "线路异常",
    }
}
