//! 应用详情的纯计算函数与显示逻辑（与界面绘制分离，便于单元测试）。

use rf_core::models::{ManagedApp, StatsRange};

use crate::app::AppCoordinator;
use crate::app::AppDetailMetrics;
use crate::ui::formatting;

/// 从指标构造图表数据：`(标签, 上传, 下载)`。
pub fn chart_series(metrics: &AppDetailMetrics, range: StatsRange) -> Vec<(String, i64, i64)> {
    if range == StatsRange::Today {
        metrics
            .hourly_buckets
            .iter()
            .map(|bucket| (formatting::hour_label(bucket.hour_timestamp), bucket.up_bytes, bucket.down_bytes))
            .collect()
    } else {
        metrics
            .daily_buckets
            .iter()
            .map(|bucket| (formatting::short_day_label(&bucket.day), bucket.up_bytes, bucket.down_bytes))
            .collect()
    }
}

/// "当前目标出站"的文字。
pub fn expected_route(coordinator: &AppCoordinator, app: &ManagedApp) -> String {
    if !coordinator.state.settings.master_enabled || !app.enabled {
        return String::from("默认网络（围栏外）");
    }
    if crate::app::app_badge(app, &coordinator.state.protection().state, &coordinator.state.settings, false)
        == rf_core::models::AppProtectionBadge::FencedBlocked
    {
        return String::from("REJECT（围栏封闭）");
    }
    let outbound = coordinator.state.settings.wg_outbound_name.clone();
    if outbound.trim().is_empty() {
        String::from("未指定出站")
    } else {
        outbound
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chart_series_uses_hour_labels_for_today() {
        let metrics = AppDetailMetrics {
            hourly_buckets: vec![rf_core::models::TrafficBucket {
                app_id: String::from("a"),
                hour_timestamp: 0,
                up_bytes: 10,
                down_bytes: 20,
                conn_count: 1,
                via_wg_up: 0,
                via_wg_down: 0,
                off_route_conn: 0,
            }],
            ..Default::default()
        };
        let series = chart_series(&metrics, StatsRange::Today);
        assert_eq!(series.len(), 1);
        assert_eq!((series[0].1, series[0].2), (10, 20));
    }

    #[test]
    fn chart_series_uses_day_labels_for_ranges() {
        let metrics = AppDetailMetrics {
            daily_buckets: vec![rf_core::models::TrafficDailyBucket {
                app_id: String::from("a"),
                day: String::from("2026-12-07"),
                up_bytes: 1,
                down_bytes: 2,
                conn_count: 0,
                via_wg_up: 0,
                via_wg_down: 0,
                off_route_conn: 0,
            }],
            ..Default::default()
        };
        assert_eq!(chart_series(&metrics, StatsRange::Last7Days), vec![(String::from("12-07"), 1, 2)]);
    }

    #[test]
    fn expected_route_reflects_settings() {
        use crate::integration::backends;
        let mut coordinator = AppCoordinator::new(backends());
        let app = ManagedApp::new("1", "a", "a", r"C:\App\a.exe", vec![], true, true, 0);

        assert_eq!(expected_route(&coordinator, &app), "未指定出站");
        coordinator.state.settings.wg_outbound_name = String::from("WG-Node");
        assert_eq!(expected_route(&coordinator, &app), "WG-Node");

        coordinator.state.settings.master_enabled = false;
        assert_eq!(expected_route(&coordinator, &app), "默认网络（围栏外）");
    }
}
