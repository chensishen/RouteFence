//! 纯函数、确定性的保护状态评估器（对应 Swift `ProtectionEvaluator`）。
//!
//! 把健康快照、设置、守护状态与连续失败次数映射为四色状态灯（绿 = 专线通行、
//! 紫 = 围栏封闭中、黄 = 已暂停或存在告警、红 = 保护失效）。它是界面状态灯的唯一依据，
//! 自身不做任何 IO；输入全部以值传入，输出 [`ProtectionEvaluation`]。
//!
//! 设计取舍：
//! - 文案、分支顺序与 Swift 版逐条对应（暂停 → VPN 离线 → 规则未生效 → 手动关闭 →
//!   出站不合规 → 正常并汇总告警），以便两版对同一输入给出同一盏灯。
//! - 守护状态以 [`GuardianStatusView`] 这一最小只读视图传入，而不是直接依赖
//!   `rf-proto`，避免 `rf-core` 与 `rf-proto` 循环依赖（`rf-proto` 已依赖 `rf-core`）。
//!
//! 公开接口：
//! - [`ProtectionEvaluation`]
//! - [`GuardianStatusView`]、[`GuardianViewState`]
//! - [`ProtectionEvaluator::evaluate`]
//! - [`ProtectionEvaluator::status_light`]
//! - [`ProtectionEvaluator::app_badge`]
//! - [`ProtectionEvaluator::is_guardian_actively_blocking`]
//! - [`ProtectionEvaluator::should_trigger_line_down_block`]
//! - [`CORE_DOWN_FAILURE_THRESHOLD`]

use crate::models::{
    AppProtectionBadge, AppSettings, CoreDownAction, HealthStatus, ManagedApp,
    OutboundSafetyStatus, ProtectionState, StatusLightColor,
};

/// 连续探测失败达到该次数才判定内核失联，防止单次瞬时抖动误报。
pub const CORE_DOWN_FAILURE_THRESHOLD: usize = 2;

/// 保护状态评估结果（对应 Swift `ProtectionEvaluation`）。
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

/// 守护进程状态的只读视图（对应 Swift `GuardianStatus` 中评估器用到的字段）。
///
/// 调用方从 `rf_proto::GuardianStatus` 取出这几个字段即可；本 crate 不直接依赖 `rf-proto`。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardianStatusView {
    pub state: GuardianViewState,
    pub tun_active: bool,
    pub routes_installed: bool,
    /// 守护上报的最近错误；首尾空白会被去除后写入诊断文案。
    pub last_error: Option<String>,
}

/// 守护进程状态机取值（对应 Swift `GuardianState`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GuardianViewState {
    #[default]
    Paused,
    YieldedToVpn,
    Blocking,
}

/// 纯函数、确定性保护状态评估器。
pub struct ProtectionEvaluator;

impl ProtectionEvaluator {
    /// 判断内置守护是否正在真实执行断网阻断。
    ///
    /// 必须同时满足：策略为「守护断网保护」、守护状态已知、守护处于 `blocking`、
    /// 且守护上报 TUN 与覆盖路由均就绪。
    pub fn is_guardian_actively_blocking(
        guardian_status: Option<&GuardianStatusView>,
        settings: &AppSettings,
    ) -> bool {
        if settings.on_core_down != CoreDownAction::BlockNetwork {
            return false;
        }
        let Some(status) = guardian_status else {
            return false;
        };
        status.state == GuardianViewState::Blocking && status.tun_active && status.routes_installed
    }

    /// 出站合规判定：独立代理叶子节点不触发自动断网；策略组 / 内建伪出站 / 缺失出站
    /// 必须触发 `line_down_blocked`。
    pub fn should_trigger_line_down_block(outbound_safety: &OutboundSafetyStatus) -> bool {
        !outbound_safety.is_valid()
    }

    /// 评估当前整体围栏保护状态与顶部状态灯颜色。
    pub fn evaluate(
        settings: &AppSettings,
        health: &HealthStatus,
        guardian_status: Option<GuardianStatusView>,
        consecutive_core_failures: usize,
        line_down_blocked: bool,
        has_off_route_or_bypass_alert: bool,
    ) -> ProtectionEvaluation {
        let guardian_blocking = Self::is_guardian_actively_blocking(guardian_status.as_ref(), settings);
        let core_down =
            !health.core_reachable && consecutive_core_failures >= CORE_DOWN_FAILURE_THRESHOLD;
        let effective_core_reachable =
            health.core_reachable || consecutive_core_failures < CORE_DOWN_FAILURE_THRESHOLD;

        // 1. 围栏总开关关闭 -> 暂停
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

        // 2. VPN 离线判定：内核连续失联、TUN 网卡未激活，或当前客户端已关闭 TUN
        //    （R6：区分「VPN 已关」与「VPN 已开 · 规则未生效」）
        let current_client_tun_disabled = health.core_reachable && !health.tun_config_enabled;
        if !effective_core_reachable || !health.tun_interface_active || current_client_tun_disabled {
            let mut reasons: Vec<String> = Vec::new();
            if !effective_core_reachable {
                reasons.push(format!(
                    "Clash 内核失联（连续 {consecutive_core_failures} 次探测失败）"
                ));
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
            reasons.push(Self::guardian_not_blocking_reason(guardian_status.as_ref(), settings));
            let detail = reasons.join("；");
            return ProtectionEvaluation {
                state: ProtectionState::ProtectionFailed { reasons },
                status_light: StatusLightColor::Red,
                headline: String::from("保护失效"),
                detail,
                warnings: Vec::new(),
                should_block_line: false,
                is_core_considered_down: core_down,
                is_guardian_actively_blocking: false,
            };
        }

        // 3. VPN 已开启，但模式非 Rule 或置顶规则未生效（R6：「VPN 已开 · 规则未生效」）
        if !health.is_rule_mode() || !health.rules_valid {
            let mut reasons: Vec<String> = Vec::new();
            if !health.is_rule_mode() {
                let current_mode = if health.mode.is_empty() { "未知" } else { &health.mode };
                reasons.push(format!("Clash 当前模式为 {current_mode}（必须为 Rule 模式）"));
            }
            if !health.rules_valid {
                if health.rule_validation_issues.is_empty() {
                    reasons.push(String::from("围栏置顶规则未生效"));
                } else {
                    reasons.extend(health.rule_validation_issues.iter().cloned());
                }
            }
            if !guardian_blocking {
                reasons.push(Self::guardian_not_blocking_reason(guardian_status.as_ref(), settings));
            }

            // A.4 #5：守护已接管阻断时显示紫色；守护未接管导致保护失效时显示红色
            let light = if guardian_blocking {
                StatusLightColor::Purple
            } else {
                StatusLightColor::Red
            };
            let headline = if guardian_blocking {
                "VPN 已开 · 规则未生效（围栏封闭中）"
            } else {
                "VPN 已开 · 规则未生效"
            };
            let detail = reasons.join("；");
            return ProtectionEvaluation {
                state: ProtectionState::VpnActiveRulesInvalid {
                    reasons,
                    guardian_blocking,
                },
                status_light: light,
                headline: String::from(headline),
                detail,
                warnings: Vec::new(),
                should_block_line: false,
                is_core_considered_down: false,
                is_guardian_actively_blocking: guardian_blocking,
            };
        }

        // 4. 手动关闭专属线路 -> 紫色围栏封闭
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

        // 5. 出站安全校验失败（策略组 / 内建伪出站 / 缺失）或已触发线路阻断 -> 紫色围栏封闭
        let outbound_unsafe = Self::should_trigger_line_down_block(&health.outbound_safety);
        if outbound_unsafe || line_down_blocked {
            let reason = if outbound_unsafe {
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
        let mut warnings: Vec<String> = Vec::new();
        if !health.core_reachable && consecutive_core_failures > 0 {
            warnings.push(format!(
                "Clash 控制口瞬时探测失败（第 {consecutive_core_failures} 次），等待重试确认"
            ));
        }
        if health.ipv6_enabled || health.dns_ipv6_enabled {
            warnings.push(String::from("IPv6 未关闭，存在直连泄漏风险"));
        }
        if !health.dns_respect_rules {
            warnings.push(String::from("DNS 未启用 respect-rules，存在 DNS 泄漏风险"));
        }
        if let Some(delay_error) = health.outbound_delay_error.as_deref().filter(|e| !e.is_empty()) {
            warnings.push(format!("代理叶子节点延迟探测超时：{delay_error}"));
        }
        if has_off_route_or_bypass_alert {
            warnings.push(String::from("检测到出站偏离或疑似旁路直连告警"));
        }

        let has_any_warning = has_off_route_or_bypass_alert || !warnings.is_empty();
        ProtectionEvaluation {
            state: ProtectionState::Normal,
            status_light: if has_any_warning {
                StatusLightColor::Yellow
            } else {
                StatusLightColor::Green
            },
            headline: String::from(if has_any_warning { "专线通行（存在告警）" } else { "专线通行" }),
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

    /// 根据状态与非致命告警推导顶部状态灯颜色（A.4 #5）。
    pub fn status_light(state: &ProtectionState, has_warnings: bool) -> StatusLightColor {
        match state {
            ProtectionState::Normal => {
                if has_warnings {
                    StatusLightColor::Yellow
                } else {
                    StatusLightColor::Green
                }
            }
            ProtectionState::Paused => StatusLightColor::Yellow,
            ProtectionState::LineManuallyClosed
            | ProtectionState::LineDownBlocked { .. }
            | ProtectionState::VpnOfflineGuardianBlocking { .. } => StatusLightColor::Purple,
            ProtectionState::VpnActiveRulesInvalid { guardian_blocking, .. } => {
                if *guardian_blocking {
                    StatusLightColor::Purple
                } else {
                    StatusLightColor::Red
                }
            }
            ProtectionState::ProtectionFailed { .. } => StatusLightColor::Red,
        }
    }

    /// 计算单个围栏内应用的状态徽章（M3.8：仅 4 种，绝无「已冻结」）。
    pub fn app_badge(
        app: &ManagedApp,
        protection_state: &ProtectionState,
        settings: &AppSettings,
        has_app_anomaly: bool,
    ) -> AppProtectionBadge {
        if !settings.master_enabled || !app.enabled {
            return AppProtectionBadge::OutsideFence;
        }
        match protection_state {
            ProtectionState::Paused => AppProtectionBadge::OutsideFence,
            ProtectionState::LineManuallyClosed
            | ProtectionState::LineDownBlocked { .. }
            | ProtectionState::VpnOfflineGuardianBlocking { .. } => AppProtectionBadge::FencedBlocked,
            ProtectionState::VpnActiveRulesInvalid { guardian_blocking, .. } => {
                if *guardian_blocking {
                    AppProtectionBadge::FencedBlocked
                } else {
                    AppProtectionBadge::LineAnomaly
                }
            }
            ProtectionState::ProtectionFailed { .. } => AppProtectionBadge::LineAnomaly,
            ProtectionState::Normal => {
                if has_app_anomaly {
                    AppProtectionBadge::LineAnomaly
                } else {
                    AppProtectionBadge::Routed
                }
            }
        }
    }

    /// 说明「守护为何没有接管阻断」，用于红灯与紫灯的文案（对应 Swift 同名私有函数）。
    fn guardian_not_blocking_reason(
        guardian_status: Option<&GuardianStatusView>,
        settings: &AppSettings,
    ) -> String {
        if settings.on_core_down != CoreDownAction::BlockNetwork {
            return String::from("当前策略为「仅断开连接」，未启用内置断网守护");
        }
        let Some(status) = guardian_status else {
            return String::from("内置断网守护未授权或 IPC 不可达");
        };
        let trimmed_error = status.last_error.as_deref().map(str::trim).unwrap_or("");
        if !trimmed_error.is_empty() {
            return format!("内置断网守护异常（{trimmed_error}）");
        }
        match status.state {
            GuardianViewState::Paused => String::from("内置断网守护处于暂停状态"),
            GuardianViewState::YieldedToVpn => String::from("内置断网守护尚未切入阻断状态"),
            GuardianViewState::Blocking => {
                if !status.tun_active || !status.routes_installed {
                    String::from("内置断网守护 TUN 或覆盖路由未就绪")
                } else {
                    String::from("内置断网守护当前状态为 blocking，未执行阻断")
                }
            }
        }
    }
}
