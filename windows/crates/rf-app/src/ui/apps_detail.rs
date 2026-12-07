//! 应用详情（移植自 macOS 版 `AppDetailView`）：实时连接、流量趋势、目标主机与扩展路径。

use egui::{Color32, RichText, Ui};

use rf_core::models::{ManagedApp, StatsRange};

use crate::app::AppDetailMetrics;
use crate::app::AppCoordinator;
use crate::ui::{app_metrics, formatting, widgets, UiState};

/// 移除应用的确认窗口。
pub fn confirm_remove(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState, app: &ManagedApp) {
    let mut open = true;
    let ctx = ui.ctx().clone();
    let mut confirmed = false;
    let mut cancelled = false;
    egui::Window::new("确认移除应用")
        .collapsible(false)
        .resizable(false)
        .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
        .open(&mut open)
        .show(&ctx, |ui| {
            ui.label(RichText::new(format!("确认将「{}」从围栏列表中移除？", app.name)).strong());
            ui.label(widgets::muted("移除后该应用将退出围栏规则并刷新系统 DNS 缓存，恢复默认网络。"));
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("移除应用").clicked() {
                    confirmed = true;
                }
                if ui.button("取消").clicked() {
                    cancelled = true;
                }
            });
        });
    if confirmed {
        coordinator.remove_app(&app.id);
        ui_state.confirm_remove_app = None;
    } else if cancelled || !open {
        ui_state.confirm_remove_app = None;
    }
}

/// 页头：名称、徽章、路径、围栏开关与移除按钮。
fn header(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState, app: &ManagedApp) {
    let badge = coordinator.state.badge(app);
    widgets::card(ui, None, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&app.name).size(16.5).strong());
                    widgets::pill(ui, crate::app::badge_label(badge), crate::app::badge_rgb(badge));
                });
                ui.label(RichText::new(&app.app_id).monospace().size(11.0).weak());
                ui.label(RichText::new(&app.exe_path).monospace().size(11.0).weak());
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("移除应用").clicked() {
                    ui_state.confirm_remove_app = Some(app.id.clone());
                }
                let mut enabled = app.enabled;
                if ui.checkbox(&mut enabled, "已加入围栏").changed() {
                    coordinator.set_app_enabled(&app.id, enabled);
                }
            });
        });
    });
}

/// 指标行：目标出站、活跃连接、偏离连接、总流量。
fn summary_row(ui: &mut Ui, coordinator: &mut AppCoordinator, metrics: &AppDetailMetrics, app: &ManagedApp) {
    let connections: Vec<&rf_core::models::LiveConnection> = coordinator
        .state
        .live_connections
        .iter()
        .filter(|connection| connection.app_id.as_deref() == Some(app.id.as_str()))
        .collect();
    let off_route = connections.iter().filter(|connection| connection.is_off_route).count();
    ui.horizontal(|ui| {
        widgets::metric_tile(ui, "当前目标出站", &app_metrics::expected_route(coordinator, app), "", [142, 142, 147]);
        widgets::metric_tile(ui, "实时活跃连接", &format!("{} 条", connections.len()), "", [10, 132, 255]);
        widgets::metric_tile(
            ui,
            "偏离连接",
            &format!("{off_route} 条"),
            "",
            if off_route > 0 { [255, 59, 48] } else { [52, 199, 89] },
        );
        widgets::metric_tile(
            ui,
            &format!("{}总流量", formatting::stats_range_name(coordinator.state.selected_stats_range)),
            &formatting::bytes(metrics.summary.total_bytes()),
            "",
            [142, 142, 147],
        );
    });
}

/// 实时连接表。
fn live_connections(ui: &mut Ui, coordinator: &AppCoordinator, app: &ManagedApp) {
    let mut connections: Vec<&rf_core::models::LiveConnection> = coordinator
        .state
        .live_connections
        .iter()
        .filter(|connection| connection.app_id.as_deref() == Some(app.id.as_str()))
        .collect();
    connections.sort_by(|left, right| {
        (right.upload_bytes + right.download_bytes).cmp(&(left.upload_bytes + left.download_bytes))
    });

    widgets::section_title(ui, format!("实时连接（{}）", connections.len()));
    if connections.is_empty() {
        ui.label(widgets::muted(if coordinator.state.health.core_reachable {
            "当前没有检测到该应用的活跃代理连接。"
        } else {
            "Clash 离线 · 无实时连接快照"
        }));
        return;
    }
    egui::Grid::new("live_connections").striped(true).show(ui, |ui| {
        ui.label(RichText::new("目标主机").size(11.0).strong());
        ui.label(RichText::new("协议").size(11.0).strong());
        ui.label(RichText::new("终端出站").size(11.0).strong());
        ui.label(RichText::new("命中规则").size(11.0).strong());
        ui.label(RichText::new("上传 / 下载").size(11.0).strong());
        ui.end_row();
        for connection in connections.iter().take(50) {
            let host = if connection.host.is_empty() { &connection.destination_ip } else { &connection.host };
            let host_text = RichText::new(host).size(11.5);
            ui.label(if connection.is_off_route {
                host_text.color(Color32::from_rgb(255, 59, 48))
            } else {
                host_text
            });
            ui.label(RichText::new(connection.network.to_uppercase()).monospace().size(10.5));
            ui.label(RichText::new(&connection.terminal_outbound).monospace().size(11.0));
            ui.label(widgets::muted(&connection.rule).size(10.5));
            ui.label(
                RichText::new(format!(
                    "↑{} ↓{}",
                    formatting::bytes(connection.upload_bytes),
                    formatting::bytes(connection.download_bytes)
                ))
                .monospace()
                .size(10.5),
            );
            ui.end_row();
        }
    });
}

/// 流量趋势卡片（自绘柱状图）。
fn traffic_trend(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState, metrics: &AppDetailMetrics) {
    ui.horizontal(|ui| {
        widgets::section_title(ui, "流量趋势");
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let previous = ui_state.detail_range;
            egui::ComboBox::from_id_salt("detail_range")
                .selected_text(formatting::stats_range_name(ui_state.detail_range))
                .show_ui(ui, |ui| {
                    for range in StatsRange::ALL {
                        ui.selectable_value(&mut ui_state.detail_range, range, formatting::stats_range_name(range));
                    }
                });
            if previous != ui_state.detail_range {
                ui_state.detail_key.clear();
            }
        });
    });
    let series = app_metrics::chart_series(metrics, ui_state.detail_range);
    widgets::card(ui, None, |ui| {
        ui.label(widgets::muted(crate::ui::apps::traffic_line(&metrics.summary)));
        widgets::traffic_chart(ui, &series, 168.0);
    });
    let _ = coordinator;
}

/// 目标主机 Top 10。
fn top_hosts(ui: &mut Ui, ui_state: &UiState, metrics: &AppDetailMetrics) {
    widgets::section_title(ui, format!("目标主机 Top 10（{}）", formatting::stats_range_name(ui_state.detail_range)));
    if metrics.top_hosts.is_empty() {
        ui.label(widgets::muted("暂无目标主机统计记录。"));
        return;
    }
    egui::Grid::new("top_hosts").striped(true).show(ui, |ui| {
        for header in ["主机", "上传", "下载", "总计"] {
            ui.label(RichText::new(header).size(11.0).strong());
        }
        ui.end_row();
        for host in &metrics.top_hosts {
            ui.label(RichText::new(&host.host).monospace().size(11.5));
            ui.label(RichText::new(formatting::bytes(host.up_bytes)).monospace().size(11.0));
            ui.label(RichText::new(formatting::bytes(host.down_bytes)).monospace().size(11.0));
            ui.label(RichText::new(formatting::bytes(host.total_bytes())).monospace().size(11.0));
            ui.end_row();
        }
    });
}

/// 扩展关联路径编辑。
fn extra_paths(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState, app: &ManagedApp) {
    widgets::section_title(ui, "扩展关联路径（extraPaths）");
    ui.label(widgets::muted(
        "若该应用会调用安装包之外的辅助可执行文件或守护进程，可将其绝对路径添加到此处一并纳入围栏规则。",
    ));
    if app.extra_paths.is_empty() {
        ui.label(widgets::muted("未配置扩展路径"));
    } else {
        for path in &app.extra_paths {
            ui.horizontal(|ui| {
                ui.label(RichText::new(path).monospace().size(11.5));
                if ui.small_button("移除").clicked() {
                    let remaining: Vec<String> =
                        app.extra_paths.iter().filter(|item| *item != path).cloned().collect();
                    coordinator.update_extra_paths(&app.id, remaining);
                }
            });
        }
    }
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut ui_state.extra_path_input).desired_width(320.0)
            .hint_text("例如 C:\\Tools\\helper.exe"));
        if ui.button("浏览…").clicked() {
            let picked = rfd::FileDialog::new()
                .set_title("选择扩展关联的可执行文件")
                .add_filter("可执行文件", &["exe"])
                .pick_file();
            if let Some(path) = picked {
                ui_state.extra_path_input = path.to_string_lossy().to_string();
            }
        }
        if ui.button("添加").clicked() && !ui_state.extra_path_input.trim().is_empty() {
            let mut paths = app.extra_paths.clone();
            paths.push(ui_state.extra_path_input.trim().to_string());
            ui_state.extra_path_input.clear();
            coordinator.update_extra_paths(&app.id, paths);
        }
    });
}

/// 绘制详情面板。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState, app: &ManagedApp) {
    let key = format!("{}-{}", app.id, formatting::stats_range_name(ui_state.detail_range));
    if ui_state.detail_key != key || ui_state.detail_metrics.is_none() {
        ui_state.detail_metrics = Some(coordinator.load_app_detail_metrics(&app.id, ui_state.detail_range));
        ui_state.detail_key = key;
    }
    let metrics = ui_state.detail_metrics.clone().unwrap_or_default();

    egui::ScrollArea::vertical().show(ui, |ui| {
        ui.add_space(4.0);
        header(ui, coordinator, ui_state, app);
        summary_row(ui, coordinator, &metrics, app);
        live_connections(ui, coordinator, app);
        traffic_trend(ui, coordinator, ui_state, &metrics);
        top_hosts(ui, ui_state, &metrics);
        extra_paths(ui, coordinator, ui_state, app);
        ui.add_space(8.0);
    });
}
