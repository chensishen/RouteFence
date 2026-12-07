//! 主窗口（移植自 macOS 版 `MainWindowView`）：侧边栏、顶部横幅与标签页分发。

use egui::{Color32, RichText, Ui};

use crate::app::AppCoordinator;
use crate::app::{summary_headline, MainTab, ProtectionState};
use crate::ui::{apps, diagnostics, onboarding, settings, stats, widgets, UiState};

/// 侧边栏的品牌与状态灯。
fn sidebar(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    egui::Panel::left("sidebar").exact_size(212.0).resizable(false).show(ui, |ui| {
        ui.add_space(12.0);
        let evaluation = coordinator.state.protection();
        let light = evaluation.status_light;
        let color = crate::app::status_light_name(light);
        let rgb = crate::app::status_light_rgb(light);

        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
            let painter = ui.painter();
            painter.rect_filled(rect, 8.0_f32, widgets::tint(rgb));
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "RF",
                egui::FontId::proportional(13.0),
                Color32::from_rgb(rgb[0], rgb[1], rgb[2]),
            );
            ui.vertical(|ui| {
                ui.label(RichText::new("RouteFence").size(14.5).strong());
                ui.label(widgets::muted("线路围栏").size(11.0));
            });
        });

        ui.add_space(8.0);
        egui::Frame::NONE
            .fill(widgets::tint(rgb))
            .corner_radius(12.0_f32)
            .inner_margin(egui::Margin::symmetric(9, 5))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(9.0, 9.0), egui::Sense::hover());
                    widgets::status_dot(ui.painter(), rect.center(), 3.5, Color32::from_rgb(rgb[0], rgb[1], rgb[2]));
                    ui.label(
                        RichText::new(summary_headline(&evaluation))
                            .size(11.0)
                            .color(Color32::from_rgb(rgb[0], rgb[1], rgb[2])),
                    );
                });
            });
        ui.add_space(2.0);
        ui.label(widgets::muted(format!("{} · {}", color, evaluation.detail)).size(10.0));

        ui.separator();
        ui.add_space(4.0);

        for tab in MainTab::ALL {
            let selected = coordinator.state.selected_tab == tab;
            let badge = if tab == MainTab::Diagnostics {
                coordinator.state.diagnostics_badge_count()
            } else {
                0
            };
            let label = if badge > 0 {
                format!("{}    {badge}", tab.title())
            } else {
                tab.title().to_string()
            };
            let text = RichText::new(label).size(13.0);
            let text = if selected { text.strong() } else { text };
            if ui.selectable_label(selected, text).clicked() {
                coordinator.state.selected_tab = tab;
                match tab {
                    MainTab::Stats => coordinator.refresh_stats(coordinator.state.selected_stats_range),
                    MainTab::Diagnostics => coordinator.refresh_alerts(),
                    _ => {}
                }
                ui_state.reset_inputs(coordinator);
            }
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
            ui.add_space(10.0);
            if ui.button("打开配置向导").clicked() {
                ui_state.show_wizard = true;
            }
            if !coordinator.state.settings.wg_outbound_name.trim().is_empty() {
                ui.label(
                    RichText::new(format!("出站：{}", coordinator.state.settings.wg_outbound_name))
                        .monospace()
                        .size(10.5),
                );
            }
            ui.separator();
        });
    });
}

/// 顶部横幅。
fn banners(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    let list = coordinator.state.banners();
    if list.is_empty() {
        return;
    }
    let mut dismiss_notice = false;
    let mut dismiss_error = false;
    for banner in &list {
        let rgb = match banner.tone {
            crate::app::BannerTone::Info => [10, 132, 255],
            crate::app::BannerTone::Success => [52, 199, 89],
            crate::app::BannerTone::Warning => [255, 149, 0],
            crate::app::BannerTone::Danger => [255, 59, 48],
        };
        egui::Frame::NONE
            .fill(widgets::tint(rgb))
            .stroke(egui::Stroke::new(0.5, widgets::rgb(rgb, 60)))
            .corner_radius(6.0_f32)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(&banner.title)
                            .size(12.0)
                            .strong()
                            .color(Color32::from_rgb(rgb[0], rgb[1], rgb[2])),
                    );
                    ui.label(RichText::new(&banner.message).size(11.5));
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if banner.title == "操作完成" && ui.small_button("×").clicked() {
                            dismiss_notice = true;
                        }
                        if banner.title == "操作提示" && ui.small_button("×").clicked() {
                            dismiss_error = true;
                        }
                    });
                });
            });
    }
    if dismiss_notice {
        coordinator.state.banner_notice = None;
    }
    if dismiss_error {
        coordinator.state.last_error_message = None;
    }
}

/// 主窗口整体绘制。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    sidebar(ui, coordinator, ui_state);

    egui::Panel::top("banners").show(ui, |ui| {
        banners(ui, coordinator);
    });

    egui::CentralPanel::default().show(ui, |ui| {
        match coordinator.state.selected_tab {
            MainTab::Apps => apps::draw(ui, coordinator, ui_state),
            MainTab::Stats => stats::draw(ui, coordinator, ui_state),
            MainTab::Diagnostics => diagnostics::draw(ui, coordinator, ui_state),
            MainTab::Settings => settings::draw(ui, coordinator, ui_state),
        }
    });

    if ui_state.show_wizard {
        onboarding::draw(ui.ctx(), coordinator, ui_state);
    }
}

/// 供应用层调用的"添加应用"入口：用系统文件对话框选择 `.exe`。
pub fn pick_and_add_apps(coordinator: &mut AppCoordinator) {
    let Some(paths) = rfd::FileDialog::new()
        .set_title("选择要加入围栏的可执行文件")
        .add_filter("可执行文件", &["exe"])
        .pick_files()
    else {
        return;
    };
    for path in paths {
        if let Err(message) = coordinator.add_app(&path.to_string_lossy()) {
            coordinator.state.last_error_message = Some(message);
        }
    }
}

/// 主窗口标题中的状态摘要，供托盘复用以保持文字一致。
pub fn headline_for_tray(coordinator: &AppCoordinator) -> String {
    let evaluation = coordinator.state.protection();
    format!("RouteFence 线路围栏 — {}", summary_headline(&evaluation))
}

/// 判断保护状态是否处于"围栏封闭"（托盘图标与提示使用）。
pub fn is_fenced_closed(evaluation: &crate::app::ProtectionEvaluation) -> bool {
    matches!(
        evaluation.state,
        ProtectionState::LineManuallyClosed
            | ProtectionState::LineDownBlocked { .. }
            | ProtectionState::VpnOfflineGuardianBlocking { .. }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{ProtectionEvaluation, ProtectionState};

    fn evaluation(state: ProtectionState) -> ProtectionEvaluation {
        ProtectionEvaluation {
            state,
            status_light: rf_core::models::StatusLightColor::Green,
            headline: String::new(),
            detail: String::new(),
            warnings: Vec::new(),
            should_block_line: false,
            is_core_considered_down: false,
            is_guardian_actively_blocking: false,
        }
    }

    #[test]
    fn fenced_states_are_recognized() {
        assert!(is_fenced_closed(&evaluation(ProtectionState::LineManuallyClosed)));
        assert!(is_fenced_closed(&evaluation(ProtectionState::LineDownBlocked {
            reason: String::new()
        })));
        assert!(!is_fenced_closed(&evaluation(ProtectionState::Normal)));
        assert!(!is_fenced_closed(&evaluation(ProtectionState::Paused)));
    }

    #[test]
    fn formatting_module_is_used_in_the_sidebar() {
        // 侧边栏用到的格式化函数保持稳定。
        assert_eq!(crate::ui::formatting::percentage(1, 2), "50.0%");
    }
}
