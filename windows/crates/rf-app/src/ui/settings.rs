//! 设置（移植自 macOS 版 `SettingsView`）：客户端接入、出站、保护策略、守护服务与覆写片段。

use egui::{RichText, Ui};

use rf_core::models::{AccessMode, CoreDownAction};

use crate::app::AppCoordinator;
use crate::ui::{formatting, settings_outbound, widgets, UiState};

/// 卡片：标题 + 副标题 + 内容。
fn section(ui: &mut Ui, title: &str, subtitle: &str, add: impl FnOnce(&mut Ui)) {
    widgets::card(ui, None, |ui| {
        ui.label(RichText::new(title).size(13.0).strong());
        ui.label(widgets::muted(subtitle).size(11.0));
        ui.add_space(6.0);
        add(ui);
    });
}

fn header(ui: &mut Ui, ui_state: &mut UiState) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("设置").size(16.0).strong());
            ui.label(widgets::muted("配置 Clash 客户端接入、专属代理叶子线路、围栏守护与覆写片段").size(11.5));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("重新打开配置向导").clicked() {
                ui_state.show_wizard = true;
            }
        });
    });
}

/// 客户端接入。
fn client_section(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    section(ui, "Clash 客户端接入", "支持 FlClash 与 Clash Verge Rev（含 Service Mode Unix Socket），仅允许本机回环或合法本地 Socket", |ui| {
        ui.horizontal(|ui| {
            for mode in [AccessMode::FlClashController, AccessMode::VergeController] {
                let selected = coordinator.state.settings.access_mode == mode;
                if ui.selectable_label(selected, mode.display_name()).clicked() && !selected {
                    coordinator.switch_access_mode(mode);
                    coordinator.persist_settings();
                    coordinator.refresh_proxies(false);
                    ui_state.reset_inputs(coordinator);
                }
            }
            ui.add_enabled(false, egui::Button::new(AccessMode::StandaloneCore.display_name()));
        });
        ui.horizontal(|ui| {
            if ui.button("自动读取客户端配置").clicked() && coordinator.run_auto_discovery(None) {
                let description = coordinator
                    .state
                    .last_discovery
                    .as_ref()
                    .map(|result| format!("已自动读取：{} → {}", formatting::transport_label(result), result.api_url))
                    .unwrap_or_default();
                coordinator.show_notice(description);
                ui_state.reset_inputs(coordinator);
            }
            if let Some(discovered) = &coordinator.state.last_discovery {
                ui.label(widgets::muted(format!(
                    "已探测：{} · {}",
                    formatting::transport_label(discovered),
                    discovered.config_path
                )));
            }
        });

        ui.add_space(6.0);
        ui.label(RichText::new("控制接口地址（API URL / Unix Socket）").size(12.0));
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut ui_state.api_url_input).desired_width(380.0).font(egui::TextStyle::Monospace));
            if ui.button("保存地址").clicked() {
                match coordinator.update_connection_settings(ui_state.api_url_input.clone()) {
                    Ok(()) => coordinator.show_notice(String::from("已更新 Clash 控制接口地址")),
                    Err(message) => coordinator.state.last_error_message = Some(message),
                }
            }
        });

        ui.add_space(6.0);
        ui.label(RichText::new("可选手动 API Secret（仅在覆盖客户端配置密钥时填写）").size(12.0));
        ui.label(widgets::muted(if coordinator.state.has_manual_secret {
            "当前：已保存手动密钥"
        } else {
            "当前：自动实时读取客户端配置"
        }));
        ui.horizontal(|ui| {
            ui.add(
                egui::TextEdit::singleline(&mut ui_state.manual_secret_input)
                    .password(true)
                    .desired_width(280.0)
                    .hint_text("留空表示自动读取客户端配置中的 secret"),
            );
            if ui.button("保存手动密钥").clicked() {
                let secret = std::mem::take(&mut ui_state.manual_secret_input);
                coordinator.save_manual_clash_secret(&secret);
            }
            if coordinator.state.has_manual_secret && ui.button("清除手动密钥").clicked() {
                coordinator.save_manual_clash_secret("");
            }
        });
    });
}

/// 专属出站与出口验证。
fn outbound_section(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    section(
        ui,
        "专属代理线路与出口验证",
        "支持 WireGuard / VLESS / VMess / Shadowsocks / Trojan / Hysteria2 等任意独立代理叶子节点；策略组与 DIRECT / REJECT 等内建节点一律标红禁用",
        |ui| {
            settings_outbound::draw(ui, coordinator, ui_state);
            ui.add_space(6.0);
            ui.label(RichText::new("预期公网出口 IP（可选，用于出口探针自动比对）").size(12.0));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut ui_state.expected_ip_input).desired_width(240.0).font(egui::TextStyle::Monospace));
                if ui.button("保存预期 IP").clicked() {
                    coordinator.set_expected_egress_ip(ui_state.expected_ip_input.clone());
                }
            });
        },
    );
}

/// 保护失效策略。
fn strategy_section(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    section(ui, "保护失效策略（只断网，绝不冻结或强退）", "当关闭 VPN、未启动 VPN、内核退出或置顶规则失效时，仅对围栏内应用断网，窗口保持流畅可操作", |ui| {
        for action in CoreDownAction::ALL {
            let selected = coordinator.state.settings.on_core_down == action;
            if ui.radio(selected, action.display_name()).clicked() && !selected {
                coordinator.set_core_down_action(action);
            }
        }
        ui.label(widgets::muted(if coordinator.state.settings.on_core_down == CoreDownAction::BlockNetwork {
            "推荐：由内置围栏守护服务按应用阻断出站，仅对围栏内应用断网，围栏外应用与 Clash 客户端不受影响。"
        } else {
            "提示：「仅断开连接」在 VPN 关闭后无法拦住围栏内应用新发起的本地直连。"
        }));
    });
}

/// 围栏守护服务管理。
fn guardian_section(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    section(ui, "围栏守护（内置断网守护）", "Windows 版以 WFP 按应用阻断出站；安装需要管理员授权", |ui| {
        let install_state = coordinator.state.guardian_install_state;
        ui.horizontal(|ui| {
            ui.label(format!("安装状态：{}", formatting::install_state_label(install_state)));
            if let Some(status) = &coordinator.state.guardian_status {
                ui.separator();
                ui.label(format!("运行状态：{}", formatting::guardian_state_name(status.state)));
                ui.separator();
                ui.label(format!("版本：v{}", status.binary_version));
                ui.separator();
                ui.label(format!("PID：{}", status.daemon_pid));
            }
        });
        ui.horizontal(|ui| {
            if install_state != crate::integration::GuardianInstallState::InstalledUpToDate
                && ui.button("启用内置断网保护（一次性授权）").clicked()
            {
                coordinator.authorize_guardian();
            }
            if install_state != crate::integration::GuardianInstallState::NotInstalled
                && ui.button("撤销授权").clicked()
            {
                ui_state.confirm_revoke_guardian = true;
            }
            if ui.button("刷新守护状态").clicked() {
                coordinator.sync_guardian_now(false);
            }
        });
    });
}

/// 常规设置。
fn general_section(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    section(ui, "常规设置", "局域网放行策略与系统开机自启", |ui| {
        let mut allow_lan = coordinator.state.settings.allow_lan;
        if ui.checkbox(&mut allow_lan, "放行局域网（allowLAN）").changed() {
            coordinator.set_allow_lan(allow_lan);
        }
        ui.label(widgets::muted(
            "开启后允许 LAN / PRIVATE 私网直连规则前置；默认关闭，仅保留本机回环与 WireGuard 服务端 /32 防自环规则。",
        ));
        let mut launch = coordinator.state.settings.launch_at_login;
        ui.add_enabled(false, egui::Checkbox::new(&mut launch, "开机自动启动（尚未接入）"));
    });
}

/// 覆写片段。
fn snippet_section(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    let is_verge = coordinator.state.settings.access_mode == AccessMode::VergeController;
    let title = if is_verge {
        "Clash Verge Rev 全局扩展脚本片段（Script.js）"
    } else {
        "FlClash / Mihomo 覆写配置片段（YAML）"
    };
    section(ui, title, "如需手动合并或排查配置，可复制以下由 RouteFence 生成的规范片段", |ui| {
        let snippet = coordinator.current_override_snippet();
        ui.horizontal(|ui| {
            if ui.button(if ui_state.snippet_copied { "已复制" } else { "复制片段" }).clicked() {
                ui.ctx().copy_text(snippet.clone());
                ui_state.snippet_copied = true;
            }
        });
        egui::ScrollArea::both().max_height(200.0).show(ui, |ui| {
            ui.add(
                egui::Label::new(RichText::new(&snippet).monospace().size(11.0))
                    .wrap_mode(egui::TextWrapMode::Extend),
            );
        });
    });
}

/// 撤销守护服务授权确认框。
fn revoke_confirm(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    let mut open = true;
    let mut confirmed = false;
    egui::Window::new("确认撤销内置围栏守护授权？")
        .collapsible(false)
        .resizable(false)
        .open(&mut open)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .show(ui.ctx(), |ui| {
            ui.label(widgets::muted("将优雅关闭守护进程并卸载全部 WFP 过滤器，再删除特权文件与 Socket。"));
            ui.horizontal(|ui| {
                if ui.button("撤销授权并清理文件").clicked() {
                    confirmed = true;
                }
                if ui.button("取消").clicked() {
                    ui_state.confirm_revoke_guardian = false;
                }
            });
        });
    if confirmed {
        coordinator.revoke_guardian();
        ui_state.confirm_revoke_guardian = false;
    } else if !open {
        ui_state.confirm_revoke_guardian = false;
    }
}

/// 绘制设置页。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    if ui_state.api_url_input.is_empty() {
        ui_state.reset_inputs(coordinator);
    }
    header(ui, ui_state);
    ui.separator();
    if ui_state.confirm_revoke_guardian {
        revoke_confirm(ui, coordinator, ui_state);
    }
    egui::ScrollArea::vertical().show(ui, |ui| {
        client_section(ui, coordinator, ui_state);
        ui.add_space(8.0);
        outbound_section(ui, coordinator, ui_state);
        ui.add_space(8.0);
        strategy_section(ui, coordinator);
        ui.add_space(8.0);
        guardian_section(ui, coordinator, ui_state);
        ui.add_space(8.0);
        general_section(ui, coordinator);
        ui.add_space(8.0);
        snippet_section(ui, coordinator, ui_state);
        ui.add_space(8.0);
    });
}
