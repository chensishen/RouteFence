//! 围栏内应用列表（移植自 macOS 版 `AppsView`）。

use egui::{Color32, RichText, Ui};

use rf_core::models::{ManagedApp, TrafficSummary};

use crate::app::AppCoordinator;
use crate::ui::{apps_detail, formatting, main_window, widgets, UiState};

/// 一行应用的两个可能操作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowAction {
    Select,
    ToggleEnabled,
}

/// 工具栏：标题、总开关、专属线路开关与"添加应用"。
fn toolbar(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("围栏内应用").size(16.0).strong());
            ui.label(widgets::muted(coordinator.state.apps_summary()).size(11.5));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("添加应用").clicked() {
                main_window::pick_and_add_apps(coordinator);
            }
            let mut line_enabled = coordinator.state.settings.line_enabled();
            if ui
                .add_enabled(
                    coordinator.state.settings.master_enabled,
                    egui::Checkbox::new(&mut line_enabled, "专属线路"),
                )
                .changed()
            {
                coordinator.toggle_line_enabled(line_enabled);
            }
            let mut master = coordinator.state.settings.master_enabled;
            if ui.checkbox(&mut master, "围栏总开关").changed() {
                coordinator.toggle_master_enabled(master);
            }
        });
    });
}

/// 列表一行的用量摘要文字。
pub fn traffic_summary_line(today: &TrafficSummary, active_connections: usize) -> String {
    format!(
        "今日 ↑ {}  ↓ {} · {} 活跃",
        formatting::bytes(today.up_bytes),
        formatting::bytes(today.down_bytes),
        active_connections
    )
}

/// 绘制一行应用，返回用户在该行上触发的操作（选择或切换围栏开关）。
pub fn app_row(ui: &mut Ui, coordinator: &AppCoordinator, app: &ManagedApp) -> Option<RowAction> {
    let selected = coordinator.state.selected_app_id.as_deref() == Some(app.id.as_str());
    let badge = coordinator.state.badge(app);
    let badge_color = crate::app::badge_rgb(badge);
    let today = coordinator.state.today_app_summaries.get(&app.id).cloned().unwrap_or_default();
    let active = coordinator.state.per_app_active_counts.get(&app.id).copied().unwrap_or(0);

    let mut toggle = false;
    let frame = egui::Frame::NONE
        .fill(if selected { ui.visuals().selection.bg_fill } else { ui.visuals().faint_bg_color })
        .stroke(egui::Stroke::new(0.5, ui.visuals().widgets.noninteractive.bg_stroke.color))
        .corner_radius(7.0_f32)
        .inner_margin(egui::Margin::symmetric(10, 8))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&app.name).size(13.0).strong());
                        widgets::pill(ui, crate::app::badge_label(badge), badge_color);
                    });
                    ui.label(RichText::new(&app.exe_path).monospace().size(10.5).weak());
                    ui.label(RichText::new(traffic_summary_line(&today, active)).monospace().size(10.5).weak());
                });
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let mut enabled = app.enabled;
                    if ui.checkbox(&mut enabled, "").changed() {
                        toggle = true;
                    }
                });
            });
        });
    ui.add_space(2.0);

    if toggle {
        return Some(RowAction::ToggleEnabled);
    }
    if frame.response.interact(egui::Sense::click()).clicked() {
        return Some(RowAction::Select);
    }
    None
}

/// 空状态。
fn empty_state(ui: &mut Ui, coordinator: &mut AppCoordinator) {
    ui.vertical_centered(|ui| {
        ui.add_space(80.0);
        ui.label(RichText::new(EMPTY_HINT).size(18.0).strong());
        ui.add_space(6.0);
        ui.label(
            widgets::muted(
                "添加可执行文件并开启「加入围栏」后，该应用的全部 TCP / UDP / DNS 流量将仅经由\
                 专属线路通行；线路或 VPN 失效时自动封闭断网，绝不回退本地直连。",
            )
            .size(12.0),
        );
        ui.add_space(14.0);
        if ui.button(RichText::new("添加第一个应用").size(14.0)).clicked() {
            main_window::pick_and_add_apps(coordinator);
        }
    });
}

/// 绘制应用页。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    toolbar(ui, coordinator);
    ui.separator();

    if coordinator.state.apps.is_empty() {
        empty_state(ui, coordinator);
        return;
    }

    let apps = coordinator.state.apps.clone();
    let mut pending: Option<(String, RowAction)> = None;
    egui::Panel::left("apps_list")
        .exact_size(330.0)
        .resizable(true)
        .show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for app in &apps {
                    if let Some(action) = app_row(ui, coordinator, app) {
                        pending = Some((app.id.clone(), action));
                    }
                }
            });
        });

    if let Some((app_id, action)) = pending {
        match action {
            RowAction::Select => coordinator.state.selected_app_id = Some(app_id),
            RowAction::ToggleEnabled => {
                let enabled = coordinator
                    .state
                    .apps
                    .iter()
                    .find(|app| app.id == app_id)
                    .is_some_and(|app| app.enabled);
                coordinator.set_app_enabled(&app_id, !enabled);
            }
        }
    }

    let app = coordinator.state.selected_app().cloned();
    if let Some(app) = app {
        if ui_state.confirm_remove_app.as_deref() == Some(app.id.as_str()) {
            apps_detail::confirm_remove(ui, coordinator, ui_state, &app);
        }
        apps_detail::draw(ui, coordinator, ui_state, &app);
    } else {
        ui.centered_and_justified(|ui| {
            ui.label(widgets::muted("在左侧选择一个应用查看实时连接、流量趋势与扩展路径"));
        });
    }
}

/// 空状态标题（供测试引用，确保文案存在）。
pub const EMPTY_HINT: &str = "围栏内尚无应用";

/// 徽章图标颜色。
pub fn icon_color(coordinator: &AppCoordinator, app: &ManagedApp) -> Color32 {
    let rgb = crate::app::badge_rgb(coordinator.state.badge(app));
    Color32::from_rgb(rgb[0], rgb[1], rgb[2])
}

/// 把流量数汇成一行文字（供详情与测试共用）。
pub fn traffic_line(summary: &TrafficSummary) -> String {
    format!(
        "上传 {}　下载 {}　总计 {}",
        formatting::bytes(summary.up_bytes),
        formatting::bytes(summary.down_bytes),
        formatting::bytes(summary.total_bytes())
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traffic_line_lists_upload_download_and_total() {
        let summary = TrafficSummary { up_bytes: 1024, down_bytes: 2048, ..Default::default() };
        assert_eq!(traffic_line(&summary), "上传 1.0 KB　下载 2.0 KB　总计 3.0 KB");
    }

    #[test]
    fn summary_line_shows_today_bytes_and_active_count() {
        let summary = TrafficSummary { up_bytes: 512, down_bytes: 0, ..Default::default() };
        assert_eq!(traffic_summary_line(&summary, 3), "今日 ↑ 512 B  ↓ 0 B · 3 活跃");
    }
}
