//! 四步引导向导（移植自 macOS 版 `OnboardingWizardView`）。

use egui::{RichText, Ui};

use crate::app::{AppCoordinator, WizardStep};
use crate::ui::{settings_outbound, widgets, UiState};

/// 向导步骤指示条。
fn step_indicator(ui: &mut Ui, current: WizardStep) {
    ui.horizontal(|ui| {
        for step in WizardStep::ALL {
            let done = step.number() < current.number();
            let active = step == current;
            let color = if done {
                [52, 199, 89]
            } else if active {
                [10, 132, 255]
            } else {
                [142, 142, 147]
            };
            let label = if done {
                format!("✓ {}", step.title())
            } else {
                format!("{} {}", step.number(), step.title())
            };
            widgets::pill(ui, &label, color);
        }
    });
}

/// 第一步：探测客户端。
fn step_discover(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.label(RichText::new("第一步：自动探测本机 Clash 客户端").size(15.0).strong());
    ui.label(widgets::muted(
        "RouteFence 通过本机控制口接入 FlClash 或 Clash Verge Rev（含 Service Mode Unix Socket），实时读取密钥而不触发系统凭据弹窗。",
    ));
    ui.horizontal(|ui| {
        if ui.button("自动探测 FlClash / Clash Verge Rev").clicked() {
            coordinator.run_auto_discovery(None);
            ui_state.reset_inputs(coordinator);
        }
        if coordinator.state.health.core_reachable {
            widgets::pill(ui, "控制口已连通", [52, 199, 89]);
        } else {
            widgets::pill(ui, "暂未连通（请确保客户端已启动）", [255, 149, 0]);
        }
    });

    if !coordinator.state.discovery_results.is_empty() {
        ui.label(widgets::muted("检测到的客户端配置："));
        for result in coordinator.state.discovery_results.clone() {
            let selected = coordinator.state.settings.access_mode == result.access_mode
                && coordinator.state.settings.clash_api_url == result.api_url;
            let title = if result.is_service_mode {
                format!("{}（Service Mode）", result.access_mode.display_name())
            } else {
                result.access_mode.display_name().to_string()
            };
            if ui.selectable_label(selected, format!("{title}　{}", result.api_url)).clicked() && !selected {
                ui_state.api_url_input = result.api_url.clone();
                if let Err(message) = coordinator.update_connection_settings(result.api_url.clone()) {
                    coordinator.state.last_error_message = Some(message);
                }
                coordinator.switch_access_mode(result.access_mode);
                coordinator.persist_settings();
                ui_state.reset_inputs(coordinator);
            }
        }
    }

    ui.add_space(6.0);
    ui.label(widgets::muted("手动指定控制接口地址（仅允许 loopback 或本地 Unix Socket）"));
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut ui_state.api_url_input).desired_width(360.0).font(egui::TextStyle::Monospace));
        if ui.button("应用并测试").clicked() {
            match coordinator.update_connection_settings(ui_state.api_url_input.clone()) {
                Ok(()) => coordinator.refresh_proxies(false),
                Err(message) => coordinator.state.last_error_message = Some(message),
            }
        }
    });
}

/// 第二步：选择专属出站。
fn step_outbound(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.label(RichText::new("第二步：选择专属代理叶子出站").size(15.0).strong());
    ui.label(widgets::muted(
        "围栏内应用将全部绑定到这一条不可回退的独立代理叶子出站。策略组（Selector / Fallback / URLTest 等）与 DIRECT / REJECT 等内建节点已标红禁止选择。",
    ));
    settings_outbound::draw(ui, coordinator, ui_state);
    ui.add_space(6.0);
    ui.label(RichText::new("预期出口 IP（可选，用于第 3 步探针核验）").size(12.0));
    ui.add(egui::TextEdit::singleline(&mut ui_state.expected_ip_input).desired_width(300.0).font(egui::TextStyle::Monospace));
}

/// 第三步：一键修补并验证。
fn step_patch(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.label(RichText::new("第三步：一键修补围栏规则并验证出口 IP").size(15.0).strong());
    ui.label(widgets::muted(
        "将置顶写入 managed-apps-block → REJECT 与 managed-apps → 专属出站，关闭 IPv6 并启用 dns.respect-rules: true。",
    ));
    ui.horizontal(|ui| {
        if ui.button("一键修补并重载 Clash 配置").clicked() {
            match coordinator.apply_one_click_repair() {
                Ok(()) => ui_state.wizard_patched = true,
                Err(message) => coordinator.state.last_error_message = Some(message),
            }
        }
        if ui.button("运行出口 IP 探针").clicked() {
            coordinator.run_egress_probe();
        }
    });
    let rules_ok = coordinator.state.health.rules_valid || ui_state.wizard_patched;
    widgets::pill(ui, if rules_ok { "置顶双规则集校验通过" } else { "等待修补或确认置顶规则生效" }, if rules_ok { [52, 199, 89] } else { [142, 142, 147] });
    widgets::pill(
        ui,
        if coordinator.state.health.tun_interface_active { "已检测到活跃 VPN TUN" } else { "当前未检测到活跃 VPN TUN（请在 Clash 中开启 TUN）" },
        if coordinator.state.health.tun_interface_active { [52, 199, 89] } else { [255, 149, 0] },
    );
    if let Some(probe) = &coordinator.state.last_probe_result {
        let ok = probe.ip.is_some() && probe.matches_expected;
        widgets::pill(
            ui,
            &format!("出口探针：{}（{} ms）", probe.ip.clone().unwrap_or_else(|| String::from("探测失败")), probe.latency_ms),
            if ok { [52, 199, 89] } else { [255, 59, 48] },
        );
    }
}

/// 第四步：启用围栏守护（可选）。
fn step_guardian(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    ui.label(RichText::new("第四步：启用内置围栏守护（可选，推荐）").size(15.0).strong());
    ui.label(widgets::muted(
        "内置围栏守护仅在关闭 VPN、未启动 VPN 或置顶规则异常时按应用阻断出站，对围栏内应用执行无感断网，围栏外应用与 Clash 正常联网。",
    ));
    ui.label(widgets::muted("· 安装需要一次性管理员授权，之后可随时在「设置」中一键撤销。"));
    ui.label(widgets::muted("· 您也可以先跳过此步，基础分流、流量统计与出口探针无需任何管理员授权即可使用。"));
    if coordinator.state.guardian_install_state == crate::integration::GuardianInstallState::InstalledUpToDate {
        widgets::pill(ui, "内置围栏守护已就绪", [52, 199, 89]);
    } else if ui.button("启用内置断网保护（一次性授权）").clicked() {
        coordinator.authorize_guardian();
    }
}

/// 绘制向导窗口。
pub fn draw(ctx: &egui::Context, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    let mut open = true;
    let mut finish = false;
    egui::Window::new("配置向导")
        .collapsible(false)
        .resizable(false)
        .default_width(680.0)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .open(&mut open)
        .show(ctx, |ui| {
            let current = coordinator.state.wizard.step;
            ui.label(RichText::new("欢迎使用 RouteFence（线路围栏）").size(16.5).strong());
            ui.label(widgets::muted("四步完成专属代理围栏线路配置"));
            ui.label(widgets::muted(format!("步骤 {} / 4", current.number())));
            step_indicator(ui, current);
            ui.separator();
            match current {
                WizardStep::DiscoverClient => step_discover(ui, coordinator, ui_state),
                WizardStep::SelectOutbound => step_outbound(ui, coordinator, ui_state),
                WizardStep::PatchAndVerify => step_patch(ui, coordinator, ui_state),
                WizardStep::AuthorizeGuardian => step_guardian(ui, coordinator),
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("稍后配置").clicked() {
                    finish = true;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if current == WizardStep::AuthorizeGuardian {
                        if ui.button("完成配置").clicked() {
                            finish = true;
                        }
                    } else if ui.button("下一步").clicked() {
                        let outbound = ui_state.outbound_input.trim().to_string();
                        let safety = if outbound.is_empty() || coordinator.state.proxies_map.is_empty() {
                            None
                        } else {
                            Some(coordinator.state.outbound_safety(&outbound))
                        };
                        match coordinator.state.wizard.validate_advance(&outbound, safety) {
                            Ok(()) => {
                                if !outbound.is_empty() {
                                    if let Err(message) = coordinator.update_outbound(outbound, false) {
                                        coordinator.state.last_error_message = Some(message);
                                    }
                                }
                                let ip = ui_state.expected_ip_input.trim().to_string();
                                if !ip.is_empty() {
                                    coordinator.set_expected_egress_ip(ip);
                                }
                                coordinator.state.wizard.advance();
                            }
                            Err(error) => {
                                coordinator.state.last_error_message = Some(format_wizard_error(&error));
                            }
                        }
                    }
                    if current != WizardStep::DiscoverClient && ui.button("上一步").clicked() {
                        coordinator.state.wizard.go_back();
                    }
                });
            });
        });
    if finish {
        coordinator.complete_onboarding();
        ui_state.show_wizard = false;
    } else if !open {
        ui_state.show_wizard = false;
    }
}

/// 把向导的校验错误转换为中文说明。
pub fn format_wizard_error(error: &crate::app::WizardAdvanceError) -> String {
    match error {
        crate::app::WizardAdvanceError::OutboundNotValid(detail) => format!("无法继续：{detail}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wizard_error_is_localized() {
        let error = crate::app::WizardAdvanceError::OutboundNotValid(String::from("出站为策略组"));
        assert_eq!(format_wizard_error(&error), "无法继续：出站为策略组");
    }
}
