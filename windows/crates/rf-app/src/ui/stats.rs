//! 流量统计（移植自 macOS 版 `StatsView`）：汇总、趋势图与分应用明细。

use egui::{RichText, Ui};

use rf_core::models::{StatsRange, TrafficSummary};

use crate::app::coordinator::stats::sort_apps_by_traffic;
use crate::app::AppCoordinator;
use crate::ui::{formatting, widgets, UiState};

/// 汇总卡片的数值：总流量、上传、下载、走专线占比、偏离连接数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SummaryTiles {
    pub total: String,
    pub upload: String,
    pub download: String,
    pub via_route_percent: String,
    pub off_route: String,
}

/// 从流量汇总算出展示用文字。
pub fn summary_tiles(summary: &TrafficSummary) -> SummaryTiles {
    let via_route = summary.via_wg_up + summary.via_wg_down;
    SummaryTiles {
        total: formatting::bytes(summary.total_bytes()),
        upload: formatting::bytes(summary.up_bytes),
        download: formatting::bytes(summary.down_bytes),
        via_route_percent: formatting::percentage(via_route, summary.total_bytes()),
        off_route: format!("{}", summary.off_route_conn),
    }
}

/// 全局趋势图的数据：`(标签, 上传, 下载)`。
pub fn global_chart_series(coordinator: &AppCoordinator) -> Vec<(String, i64, i64)> {
    let range = coordinator.state.selected_stats_range;
    if range == StatsRange::Today {
        coordinator
            .state
            .stats_hourly_buckets
            .iter()
            .map(|bucket| (formatting::hour_label(bucket.hour_timestamp), bucket.up_bytes, bucket.down_bytes))
            .collect()
    } else {
        coordinator
            .state
            .stats_daily_buckets
            .iter()
            .map(|bucket| (formatting::short_day_label(&bucket.day), bucket.up_bytes, bucket.down_bytes))
            .collect()
    }
}

/// 页头。
fn header(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(RichText::new("流量统计").size(16.0).strong());
            ui.label(widgets::muted("纯本机 SQLite 持久化统计 · 小时桶保留 90 天并自动按天压缩").size(11.5));
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("一键清空统计").clicked() {
                ui_state.confirm_clear_stats = true;
            }
            if ui.button("刷新").clicked() {
                coordinator.refresh_stats(coordinator.state.selected_stats_range);
            }
            let mut range = coordinator.state.selected_stats_range;
            egui::ComboBox::from_id_salt("stats_range")
                .selected_text(formatting::stats_range_name(range))
                .show_ui(ui, |ui| {
                    for candidate in StatsRange::ALL {
                        ui.selectable_value(&mut range, candidate, formatting::stats_range_name(candidate));
                    }
                });
            if range != coordinator.state.selected_stats_range {
                coordinator.refresh_stats(range);
            }
        });
    });
}

/// 汇总卡片。
fn summary_cards(ui: &mut Ui, coordinator: &AppCoordinator) {
    let tiles = summary_tiles(&coordinator.state.global_stats_summary);
    ui.horizontal(|ui| {
        widgets::metric_tile(ui, "总流量", &tiles.total, &format!("连接 {} 次", coordinator.state.global_stats_summary.conn_count), [142, 142, 147]);
        widgets::metric_tile(ui, "上传", &tiles.upload, "", [10, 132, 255]);
        widgets::metric_tile(ui, "下载", &tiles.download, "", [48, 176, 199]);
        widgets::metric_tile(ui, "走专线占比", &tiles.via_route_percent, "", [52, 199, 89]);
        let off_route = coordinator.state.global_stats_summary.off_route_conn;
        widgets::metric_tile(
            ui,
            "偏离连接数",
            &tiles.off_route,
            if off_route == 0 { "全部合规" } else { "请前往验证页排查" },
            if off_route == 0 { [52, 199, 89] } else { [255, 59, 48] },
        );
    });
}

/// 全应用流量趋势。
fn trend(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(
        ui,
        format!("全应用流量趋势（{}）", formatting::stats_range_name(coordinator.state.selected_stats_range)),
    );
    let series = global_chart_series(coordinator);
    widgets::card(ui, None, |ui| {
        widgets::traffic_chart(ui, &series, 220.0);
    });
}

/// 分应用流量明细表。
fn per_app_table(ui: &mut Ui, coordinator: &AppCoordinator) {
    widgets::section_title(
        ui,
        format!("分应用流量明细（{}）", formatting::stats_range_name(coordinator.state.selected_stats_range)),
    );
    if coordinator.state.apps.is_empty() {
        ui.label(widgets::muted("尚未添加任何应用。"));
        return;
    }
    let sorted = sort_apps_by_traffic(coordinator.state.apps.clone(), &coordinator.state.per_app_stats_summaries);
    egui::Grid::new("per_app_stats").striped(true).show(ui, |ui| {
        for header in ["应用", "状态", "上传", "下载", "总流量", "走专线", "偏离"] {
            ui.label(RichText::new(header).size(11.0).strong());
        }
        ui.end_row();
        for app in sorted {
            let summary = coordinator.state.per_app_stats_summaries.get(&app.id).cloned().unwrap_or_default();
            let via_route = summary.via_wg_up + summary.via_wg_down;
            ui.label(RichText::new(&app.name).size(12.0));
            ui.label(crate::app::badge_label(coordinator.state.badge(&app)));
            ui.label(RichText::new(formatting::bytes(summary.up_bytes)).monospace().size(11.0));
            ui.label(RichText::new(formatting::bytes(summary.down_bytes)).monospace().size(11.0));
            ui.label(RichText::new(formatting::bytes(summary.total_bytes())).monospace().size(11.0).strong());
            ui.label(RichText::new(formatting::percentage(via_route, summary.total_bytes())).monospace().size(11.0));
            ui.label(RichText::new(format!("{}", summary.off_route_conn)).monospace().size(11.0));
            ui.end_row();
        }
    });
}

/// 绘制统计页。
pub fn draw(ui: &mut Ui, coordinator: &mut AppCoordinator, ui_state: &mut UiState) {
    header(ui, coordinator, ui_state);
    ui.separator();

    if ui_state.confirm_clear_stats {
        let mut open = true;
        let mut confirmed = false;
        egui::Window::new("确认清空全部历史流量统计？")
            .collapsible(false)
            .resizable(false)
            .open(&mut open)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .show(ui.ctx(), |ui| {
                ui.label(widgets::muted("该操作将删除本机数据库中所有小时桶、按天归档与主机访问统计记录，且无法恢复。"));
                ui.horizontal(|ui| {
                    if ui.button("清空统计").clicked() {
                        confirmed = true;
                    }
                    if ui.button("取消").clicked() {
                        ui_state.confirm_clear_stats = false;
                    }
                });
            });
        if confirmed {
            coordinator.clear_traffic_stats();
            ui_state.confirm_clear_stats = false;
        } else if !open {
            ui_state.confirm_clear_stats = false;
        }
    }

    egui::ScrollArea::vertical().show(ui, |ui| {
        summary_cards(ui, coordinator);
        ui.add_space(10.0);
        trend(ui, coordinator);
        ui.add_space(10.0);
        per_app_table(ui, coordinator);
        ui.add_space(8.0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_tiles_format_numbers_and_percentages() {
        let summary = TrafficSummary {
            up_bytes: 1024,
            down_bytes: 3072,
            via_wg_up: 1024,
            via_wg_down: 3072,
            conn_count: 5,
            off_route_conn: 2,
            ..Default::default()
        };
        let tiles = summary_tiles(&summary);
        assert_eq!(tiles.total, "4.0 KB");
        assert_eq!(tiles.upload, "1.0 KB");
        assert_eq!(tiles.download, "3.0 KB");
        assert_eq!(tiles.via_route_percent, "100.0%");
        assert_eq!(tiles.off_route, "2");
    }

    #[test]
    fn summary_tiles_handle_empty_summary() {
        let tiles = summary_tiles(&TrafficSummary::default());
        assert_eq!(tiles.total, "0 B");
        assert_eq!(tiles.via_route_percent, "—");
    }
}
