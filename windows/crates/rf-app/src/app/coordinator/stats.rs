//! 流量统计与告警查询（对应 macOS 版协调器的"Stats & Alerts Queries"部分）。

use rf_core::models::StatsRange;

use crate::ui::formatting;

use super::super::state::AppDetailMetrics;
use super::AppCoordinator;

/// 把按应用统计的流量汇总按总流量从大到小排序；总流量相同时按名称排序。
pub fn sort_apps_by_traffic(
    apps: Vec<rf_core::models::ManagedApp>,
    summaries: &std::collections::BTreeMap<String, rf_core::models::TrafficSummary>,
) -> Vec<rf_core::models::ManagedApp> {
    let mut apps = apps;
    apps.sort_by(|left, right| {
        let left_total = summaries.get(&left.id).map_or(0, |summary| summary.total_bytes());
        let right_total = summaries.get(&right.id).map_or(0, |summary| summary.total_bytes());
        right_total
            .cmp(&left_total)
            .then_with(|| left.name.to_lowercase().cmp(&right.name.to_lowercase()))
    });
    apps
}

impl AppCoordinator {
    /// 刷新"今日"各应用的流量汇总。
    pub fn refresh_today_summaries(&mut self) {
        let app_ids: Vec<String> = self.state.apps.iter().map(|app| app.id.clone()).collect();
        let now = formatting::now();
        let mut summaries = std::collections::BTreeMap::new();
        for app_id in app_ids {
            if let Ok(summary) =
                self.backends.store.traffic_summary(Some(&app_id), StatsRange::Today, now)
            {
                summaries.insert(app_id, summary);
            }
        }
        self.state.today_app_summaries = summaries;
    }

    /// 刷新统计页的数据（全局汇总、各应用汇总、小时桶或天桶）。
    pub fn refresh_stats(&mut self, range: StatsRange) {
        self.state.selected_stats_range = range;
        let now = formatting::now();
        let Ok(global) = self.backends.store.traffic_summary(None, range, now) else {
            return;
        };
        self.state.global_stats_summary = global;

        let mut per_app = std::collections::BTreeMap::new();
        for app in &self.state.apps {
            if let Ok(summary) = self
                .backends
                .store
                .traffic_summary(Some(&app.id), range, now)
            {
                per_app.insert(app.id.clone(), summary);
            }
        }
        self.state.per_app_stats_summaries = per_app;

        if range == StatsRange::Today {
            let since = formatting::start_of_today(now);
            self.state.stats_hourly_buckets = self
                .backends
                .store
                .hourly_buckets(None, since, now)
                .unwrap_or_default();
            self.state.stats_daily_buckets.clear();
        } else {
            self.state.stats_hourly_buckets.clear();
            self.state.stats_daily_buckets = self
                .backends
                .store
                .daily_buckets(None, range, now)
                .unwrap_or_default();
        }
    }

    /// 读取单个应用的统计明细。
    pub fn load_app_detail_metrics(&mut self, app_id: &str, range: StatsRange) -> AppDetailMetrics {
        let now = formatting::now();
        let store = &mut self.backends.store;
        let summary = store
            .traffic_summary(Some(app_id), range, now)
            .unwrap_or_default();
        let top_hosts = store.top_hosts(app_id, range, 10, now).unwrap_or_default();
        let mut metrics = AppDetailMetrics {
            summary,
            top_hosts,
            ..AppDetailMetrics::default()
        };
        if range == StatsRange::Today {
            metrics.hourly_buckets = store
                .hourly_buckets(Some(app_id), formatting::start_of_today(now), now)
                .unwrap_or_default();
        } else {
            metrics.daily_buckets =
                store.daily_buckets(Some(app_id), range, now).unwrap_or_default();
        }
        metrics
    }

    /// 清空全部历史流量统计。
    pub fn clear_traffic_stats(&mut self) {
        match self.backends.store.clear_traffic_stats() {
            Ok(()) => {
                self.state.today_app_summaries.clear();
                self.state.per_app_stats_summaries.clear();
                self.state.global_stats_summary = rf_core::models::TrafficSummary::default();
                self.state.stats_hourly_buckets.clear();
                self.state.stats_daily_buckets.clear();
                self.show_notice(String::from("已清空全部历史流量统计"));
            }
            Err(error) => self.report_error("清空流量统计失败", &error),
        }
    }

    /// 重新读取历史告警。
    pub fn refresh_alerts(&mut self) {
        if let Ok(alerts) = self.backends.store.recent_alerts(150) {
            self.state.alerts = alerts;
        }
    }

    /// 清空历史告警与旁路巡检发现。
    pub fn clear_alerts(&mut self) {
        match self.backends.store.clear_alerts() {
            Ok(()) => {
                self.state.alerts.clear();
                self.state.bypass_findings.clear();
                self.show_notice(String::from("已清空历史告警"));
            }
            Err(error) => self.report_error("清空告警失败", &error),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use rf_core::models::{ManagedApp, TrafficSummary};

    use super::*;

    fn summary(up: i64, down: i64) -> TrafficSummary {
        TrafficSummary { up_bytes: up, down_bytes: down, ..TrafficSummary::default() }
    }

    #[test]
    fn apps_are_sorted_by_total_traffic_then_name() {
        let apps = vec![
            ManagedApp::new("z", "Zeta", "z", r"C:\Zeta.exe", vec![], true, true, 0),
            ManagedApp::new("b", "Beta", "b", r"C:\Beta.exe", vec![], true, true, 0),
            ManagedApp::new("a", "Alpha", "a", r"C:\Alpha.exe", vec![], true, true, 0),
        ];
        let mut summaries = BTreeMap::new();
        summaries.insert(String::from("z"), summary(10, 90));
        summaries.insert(String::from("b"), summary(50, 50));

        let names: Vec<String> = sort_apps_by_traffic(apps, &summaries)
            .into_iter()
            .map(|app| app.name)
            .collect();
        // Beta 与 Zeta 总流量相同，按名称排序；Alpha 没有流量，排在最后。
        assert_eq!(names, vec!["Beta", "Zeta", "Alpha"]);
    }

    #[test]
    fn apps_with_equal_traffic_are_ordered_by_name() {
        let apps = vec![
            ManagedApp::new("b", "b", "b", r"C:\B.exe", vec![], true, true, 0),
            ManagedApp::new("a", "a", "a", r"C:\A.exe", vec![], true, true, 0),
        ];
        let mut summaries = BTreeMap::new();
        summaries.insert(String::from("b"), summary(0, 0));

        let ids: Vec<String> =
            sort_apps_by_traffic(apps, &summaries).into_iter().map(|app| app.id).collect();
        assert_eq!(ids, vec!["a", "b"]);
    }
}
