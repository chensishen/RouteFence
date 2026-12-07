//! 验证与告警（移植自 macOS 版 `DiagnosticsView`）：健康检查、出口探针、旁路巡检与历史告警。

use egui::{Color32, RichText, Ui};

use crate::app::{alert_severity, AlertSeverity, AppCoordinator};
use crate::ui::{formatting, widgets, UiState};

/// 健康检查清单中的一项。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthCheck {
    pub title: String,
    pub ok: bool,
    pub detail: String,
}

/// 生成围栏链路健康检查清单。
pub fn health_checks(coordinator: &AppCoordinator) -> Vec<HealthCheck> {
    let state = &coordinator.state;
    let health = &state.health;
    let mode = if health.mode.is_empty() { String::from("未知") } else { health.mode.clone() };
    let tun_detail = if health.core_reachable && !health.tun_config_enabled {
        String::from("当前客户端已关闭 TUN 模式（tun.enable=false）")
    } else if health.tun_interface_active {
        format!("活跃（地址：{}）", health.tun_addresses.join(", "))
    } else if health.tun_config_enabled {
        String::from("配置显示开启但系统无活跃 TUN 网卡")
    } else {
        String::from("未检测到活跃 VPN TUN")
    };
    let outbound_detail = {
        let outbound = &state.settings.wg_outbound_name;
        let base = state.outbound_safety(outbound).summary();
        match health.outbound_delay_ms {
            Some(ms) => format!("{base} · 延迟 {ms} ms"),
            None => base,
        }
    };
    let guardian_ok = state.settings.on_core_down == rf_core::models::CoreDownAction::BlockNetwork
        && state.guardian_status.is_some();
    let guardian_detail = if state.settings.on_core_down != rf_core::models::CoreDownAction::BlockNetwork {
        String::from("当前策略为「仅断开连接（保护较弱）」，建议切回「守护断网保护（推荐）」")
    } else {
        match &state.guardian_status {
            Some(status) => format!(
                "{} · PID {} · TUN:{}",
                formatting::guardian_state_name(status.state),
                status.daemon_pid,
                if status.tun_active { "开" } else { "关" }
            ),
            None => String::from("未授权安装或 IPC 未连通（关 VPN 时将无法执行围栏断网兜底）"),
        }
    };

    vec![
        HealthCheck {
            title: format!("Clash 内核可达（{}）", formatting::access_mode_short_name(state.settings.access_mode)),
            ok: health.core_reachable,
            detail: if health.core_reachable {
                format!("控制口正常响应（{}）", state.settings.clash_api_url)
            } else {
                format!("连续失败 {} 次", state.live_vpn.consecutive_core_failures)
            },
        },
        HealthCheck { title: String::from("真实 TUN 活跃"), ok: health.is_effective_tun_active(), detail: tun_detail },
        HealthCheck {
            title: String::from("Rule 分流模式"),
            ok: health.is_rule_mode(),
            detail: if health.mode.is_empty() { String::from("未知模式（需为 rule）") } else { format!("当前模式：{mode}") },
        },
        HealthCheck {
            title: String::from("双规则集置顶顺序"),
            ok: health.rules_valid,
            detail: if health.rules_valid {
                String::from("managed-apps-block 严格位于 managed-apps 之前且置顶有效")
            } else {
                health.rule_validation_issues.first().cloned().unwrap_or_else(|| String::from("置顶规则缺失或顺序异常"))
            },
        },
        HealthCheck {
            title: String::from("独立代理叶子出站合规"),
            ok: health.outbound_safety.is_valid() && !state.is_smart_node_unsafe_selection,
            detail: if state.is_smart_node_unsafe_selection {
                state.smart_node_unsafe_reason.clone().unwrap_or_else(|| String::from("Clash 当前切至内建非代理节点，已自动封闭"))
            } else {
                outbound_detail
            },
        },
        HealthCheck {
            title: String::from("IPv6 关闭（防直连泄漏）"),
            ok: health.core_reachable && !health.ipv6_enabled && !health.dns_ipv6_enabled,
            detail: if !health.core_reachable {
                String::from("等待内核连接")
            } else if health.ipv6_enabled || health.dns_ipv6_enabled {
                String::from("检测到 Clash 或 DNS 启用了 IPv6")
            } else {
                String::from("Clash 与 DNS 均已关闭 IPv6")
            },
        },
        HealthCheck {
            title: String::from("DNS respect-rules"),
            ok: health.core_reachable && health.dns_respect_rules,
            detail: if !health.core_reachable {
                String::from("等待内核连接")
            } else if health.dns_respect_rules {
                String::from("已开启 dns.respect-rules: true")
            } else {
                String::from("未开启 respect-rules，存在 DNS 泄漏风险")
            },
        },
        HealthCheck { title: String::from("内置围栏守护状态"), ok: guardian_ok, detail: guardian_detail },
    ]
}

fn severity_rgb(severity: AlertSeverity) -> [u8; 3] {
    crate::app::alert_severity_rgb(severity)
}

/// 页头与操作按钮。
fn header(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("验证与告警").size(16.0).strong());
            ui.label(widgets::muted("围栏链路健康巡检、出口 IP 探针、物理网卡旁路巡检与历史告警").size(11.5));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("清空告警").clicked() {
                ui_state.confirm_clear_alerts = true;
            }
            if ui.button("立即旁路巡检").clicked() {
                coordinator.run_bypass_scan_now();
            }
            if ui.button("运行出口 IP 探针").clicked() {
                coordinator.run_egress_probe();
            }
            if ui.button("一键修复规则").clicked() {
                match coordinator.apply_one_click_repair() {
                    Ok(()) => coordinator.show_notice(String::from("一键修复已完成")),
                    Err(message) => coordinator.state.last_error_message = Some(message),
                }
            }
        });
    });
}

/// 健康检查清单。
fn checklist(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(ui, "围栏链路健康巡检");
    let checks = health_checks(coordinator);
    let columns = 2;
    egui::Grid::new("health_checks").num_columns(columns).spacing([10.0, 8.0]).show(ui, |ui| {
        for (index, check) in checks.iter().enumerate() {
            let rgb = if check.ok { [52, 199, 89] } else { [255, 149, 0] };
            widgets::card(ui, Some(widgets::rgb(rgb, 90)), |ui| {
                ui.set_min_width(330.0);
                ui.horizontal(|ui| {
                    widgets::status_icon(ui, check.ok, rgb);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&check.title).size(12.5).strong());
                        ui.label(widgets::muted(&check.detail).size(11.0));
                    });
                });
            });
            if (index + 1) % columns == 0 {
                ui.end_row();
            }
        }
    });
}

/// 出口探针卡片。
fn egress_probe(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(ui, "出口 IP 探针（EgressProbe）");
    widgets::card(ui, None, |ui| {
        if let Some(result) = &coordinator.state.last_probe_result {
            let is_match = result.ip.is_some() && result.matches_expected;
            let rgb = if is_match { [52, 199, 89] } else { [255, 59, 48] };
            ui.horizontal(|ui| {
                widgets::status_icon(ui, is_match, rgb);
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "探测出口 IP：{}（{}）",
                            result.ip.clone().unwrap_or_else(|| String::from("探测失败")),
                            if is_match { "符合预期" } else { "不符或失败" }
                        ))
                        .monospace()
                        .size(13.0),
                    );
                    let expected = &coordinator.state.settings.expected_egress_ip;
                    ui.label(
                        widgets::muted(format!(
                            "预期 IP：{} · 延迟 {} ms · 端点：{} · {}",
                            if expected.is_empty() { "未填写（仅探测）" } else { expected },
                            result.latency_ms,
                            if result.endpoint.is_empty() { "—" } else { &result.endpoint },
                            formatting::short_date_time(result.checked_at)
                        ))
                        .size(11.0),
                    );
                    if let Some(error) = result.error.as_deref().filter(|e| !e.is_empty()) {
                        ui.label(RichText::new(format!("错误信息：{error}")).size(11.0).color(Color32::from_rgb(255, 59, 48)));
                    }
                });
            });
        } else {
            ui.label(widgets::muted(
                "EgressProbe 路径常驻 managed-apps 规则集，点击右上角「运行出口 IP 探针」即可验证当前专属代理线路的真实公网出口 IP。",
            ));
        }
    });
}

/// 旁路巡检结果。
fn bypass_findings(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(ui, format!("物理网卡旁路直连巡检（{}）", coordinator.state.bypass_findings.len()));
    if let Some(scanned_at) = coordinator.state.last_bypass_scan_at {
        ui.label(widgets::muted(format!("上次巡检：{}（每 20 秒自动巡检）", formatting::short_date_time(scanned_at))));
    }
    if coordinator.state.bypass_findings.is_empty() {
        ui.label(widgets::muted("未发现围栏内应用直接绑定物理网卡的疑似旁路外连。"));
        return;
    }
    for finding in &coordinator.state.bypass_findings {
        widgets::card(ui, Some(widgets::rgb([255, 149, 0], 90)), |ui| {
            ui.horizontal(|ui| {
                widgets::status_icon(ui, false, [255, 149, 0]);
                ui.vertical(|ui| {
                    ui.label(RichText::new(format!("{} · PID {} · {}", finding.app_name, finding.pid, finding.process_name)).size(12.0));
                    ui.label(RichText::new(format!("{} → {}", finding.local_address, finding.remote_address)).monospace().size(11.0));
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(widgets::muted(format!("{} · {}", finding.protocol_name, formatting::short_date_time(finding.detected_at))));
                });
            });
        });
    }
}

/// 历史告警。
fn historical_alerts(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(ui, format!("历史告警（{}）", coordinator.state.alerts.len()));
    if coordinator.state.alerts.is_empty() {
        ui.label(widgets::muted("暂无历史告警记录。"));
        return;
    }
    egui::Grid::new("alerts").spacing([8.0, 4.0]).show(ui, |ui| {
        for alert in coordinator.state.alerts.iter().take(100) {
            let rgb = severity_rgb(alert_severity(alert.alert_type));
            widgets::pill(ui, alert.alert_type.display_name(), rgb);
            ui.label(RichText::new(&alert.detail).size(11.5));
            ui.label(widgets::muted(formatting::short_date_time(alert.timestamp)).size(10.5));
            ui.end_row();
        }
    });
}

/// 绘制诊断页。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    header(ui, coordinator, ui_state);
    ui.separator();

    if ui_state.confirm_clear_alerts {
        let mut open = true;
        let mut confirmed = false;
        egui::Window::new("确认清空历史告警？")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                ui.label(widgets::muted("该操作将删除本机数据库中的全部历史告警记录，且无法恢复。"));
                ui.horizontal(|ui| {
                    if ui.button("清空告警").clicked() {
                        confirmed = true;
                    }
                    if ui.button("取消").clicked() {
                        ui_state.confirm_clear_alerts = false;
                    }
                });
            });
        if confirmed {
            coordinator.clear_alerts();
            ui_state.confirm_clear_alerts = false;
        } else if !open {
            ui_state.confirm_clear_alerts = false;
        }
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        checklist(ui, coordinator);
        ui.add_space(10.0);
        egress_probe(ui, coordinator);
        ui.add_space(10.0);
        bypass_findings(ui, coordinator);
        ui.add_space(10.0);
        historical_alerts(ui, coordinator);
        ui.add_space(8.0);
    });
}
