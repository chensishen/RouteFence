//! 周期巡检：处理看门狗事件、流量快照、旁路巡检与出口 IP 探针。
//!
//! macOS 版由多个后台任务通过回调驱动；这里改为由界面定时调用 [`AppCoordinator::tick`]，
//! 每次调用取回并处理一批事件。主窗口隐藏时界面仍会定时被唤醒（见 `main.rs`）。

use rf_core::models::ClashProxyInfo;

use crate::integration::{BypassScanResult, LiveVPNStatus, WatchdogEvent};

use super::super::state::MainTab;
use super::{AppCoordinator, SyncedFlags};

/// 巡检间隔（毫秒）。
pub const TICK_INTERVAL_MS: u64 = 500;
/// 流量"今日"汇总的刷新间隔（毫秒）。
const SUMMARY_REFRESH_INTERVAL_MS: u64 = 2500;
/// 旁路巡检间隔（毫秒）。
// 实际巡检由 `ProbeGateway` 后端按此节奏驱动，这里保留常量用于说明与后续接线。
#[allow(dead_code)]
const BYPASS_SCAN_INTERVAL_MS: u64 = 20_000;
/// 提示横幅自动消失的时间（毫秒）。
pub const NOTICE_TIMEOUT_MS: u64 = 4000;
/// 告警列表的上限。
const MAX_ALERTS: usize = 200;

/// 判断给定时间是否到了下一次刷新的时刻。
pub fn is_due(now_ms: u64, last_ms: Option<u64>, interval_ms: u64) -> bool {
    match last_ms {
        None => true,
        Some(last) => now_ms.saturating_sub(last) >= interval_ms,
    }
}

/// 把新的告警插到列表开头，并保持列表不超过上限。
pub fn prepend_alerts(existing: &mut Vec<rf_core::models::AlertRecord>, new: Vec<rf_core::models::AlertRecord>) {
    for alert in new.into_iter().rev() {
        existing.insert(0, alert);
    }
    if existing.len() > MAX_ALERTS {
        existing.truncate(MAX_ALERTS);
    }
}

/// 判断出站列表的变化是否需要触发"智能跟随"处理。
pub fn live_proxies_changed(
    previous: &std::collections::BTreeMap<String, ClashProxyInfo>,
    next: &std::collections::BTreeMap<String, ClashProxyInfo>,
) -> bool {
    previous != next
}

impl AppCoordinator {
    /// 当前 Unix 毫秒时间戳。
    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_millis() as u64)
    }

    /// 执行一次巡检。界面按 [`TICK_INTERVAL_MS`] 定时调用。
    pub fn tick(&mut self) {
        let now = Self::now_ms();

        let events = self.backends.watchdog.poll();
        for event in events {
            self.handle_watchdog_event(event);
        }

        match self.backends.store.poll_traffic() {
            Ok(snapshot) => self.handle_traffic_snapshot(snapshot),
            Err(_) => {
                if !self.state.live_connections.is_empty() || !self.state.off_route_app_ids.is_empty() {
                    self.state.live_connections.clear();
                    self.state.per_app_active_counts.clear();
                    self.state.off_route_app_ids.clear();
                }
            }
        }

        for result in self.backends.probe.poll_bypass_scan() {
            self.handle_bypass_scan_result(result);
        }

        if is_due(now, self.last_summary_refresh_ms, SUMMARY_REFRESH_INTERVAL_MS) {
            self.last_summary_refresh_ms = Some(now);
            self.refresh_today_summaries();
            if self.state.selected_tab == MainTab::Stats {
                self.refresh_stats(self.state.selected_stats_range);
            }
        }

        self.poll_guardian();
        if self.guardian_sync_needed() {
            self.sync_guardian_now(false);
        }

        let expired = match self.notice_shown_at_ms {
            Some(shown_at) => now.saturating_sub(shown_at) >= NOTICE_TIMEOUT_MS,
            None => false,
        };
        if expired {
            self.state.banner_notice = None;
            self.notice_shown_at_ms = None;
        }
        self.next_poll_ms = Some(now + TICK_INTERVAL_MS);
    }

    fn handle_watchdog_event(&mut self, event: WatchdogEvent) {
        match event {
            WatchdogEvent::HealthUpdated(health, live) => self.handle_health_update(health, live),
            WatchdogEvent::BlockStateChanged { blocked, reason } => {
                self.state.live_vpn.line_down_blocked = blocked;
                self.state.live_vpn.line_down_reason = reason;
                self.sync_rules_to_clash();
                let ids = self.enabled_app_ids();
                self.close_connections_for_apps(&ids);
                self.sync_guardian_now(!blocked);
            }
            WatchdogEvent::AutoHealNeeded(reasons) => {
                if self.state.settings.has_configured_outbound() {
                    let _ = self.apply_one_click_repair();
                }
                let _ = reasons;
            }
            WatchdogEvent::Alert(alert_type, detail) => self.record_alert(alert_type, detail),
            WatchdogEvent::ProxiesUpdated(proxies) => self.handle_live_proxies_updated(proxies),
            WatchdogEvent::RunningClientSwitchDetected(mode) => {
                if mode.is_implemented() && mode != self.state.settings.access_mode {
                    self.switch_access_mode(mode);
                    self.persist_settings();
                    self.refresh_proxies(false);
                    self.backends.watchdog.configure(
                        &self.watchdog_context(),
                        self.state.settings.has_configured_outbound(),
                    );
                }
            }
        }
    }

    fn handle_health_update(&mut self, health: rf_core::models::HealthStatus, live: LiveVPNStatus) {
        let was_vpn_active = self.state.health.is_vpn_active();
        let was_protected = self.state.health.is_fully_protected();
        if self.state.health != health
            || self.state.live_vpn.line_down_blocked != live.line_down_blocked
            || self.state.live_vpn.line_down_reason != live.line_down_reason
        {
            self.state.health = health.clone();
            self.state.live_vpn.consecutive_core_failures = live.consecutive_core_failures;
            self.state.live_vpn.line_down_blocked = live.line_down_blocked;
            self.state.live_vpn.line_down_reason = live.line_down_reason.clone();
            self.state.live_vpn.checked_at = live.checked_at;
        }

        let vpn_just_turned_on = !was_vpn_active && health.is_vpn_active();
        let became_protected = !was_protected && health.is_fully_protected();
        if self.state.settings.master_enabled && (vpn_just_turned_on || became_protected) {
            let ids = self.enabled_app_ids();
            self.close_connections_for_apps(&ids);
            self.sync_guardian_now(became_protected);
        }
    }

    fn handle_live_proxies_updated(&mut self, proxies: std::collections::BTreeMap<String, ClashProxyInfo>) {
        if live_proxies_changed(&self.state.proxies_map, &proxies) {
            self.state.available_proxies = super::discovery::sort_proxies(
                proxies.values().cloned().collect(),
            );
            self.state.proxies_map = proxies.clone();
        }
        let current = self.state.settings.wg_outbound_name.clone();
        if !current.trim().is_empty() {
            self.record_valid_outbound(&current);
        }

        // 智能跟随：用户选中的节点在当前列表中不合规时，立即封闭围栏（不跟随内建节点）。
        let status = self.state.outbound_safety(&current);
        if !current.trim().is_empty() && !status.is_valid() {
            self.state.is_smart_node_unsafe_selection = true;
            self.state.smart_node_unsafe_reason = Some(status.summary());
            self.sync_rules_to_clash();
            let ids = self.enabled_app_ids();
            self.close_connections_for_apps(&ids);
            self.sync_guardian_now(true);
        } else if self.state.is_smart_node_unsafe_selection {
            self.state.is_smart_node_unsafe_selection = false;
            self.state.smart_node_unsafe_reason = None;
            self.sync_rules_to_clash();
            self.sync_guardian_now(true);
            self.show_notice(format!("代理节点已恢复合规（{current}），围栏已解除封闭"));
        }
    }

    fn handle_traffic_snapshot(&mut self, snapshot: crate::integration::TrafficSnapshot) {
        self.state.live_connections = snapshot.live_connections;
        self.state.per_app_active_counts = snapshot.per_app_active_counts;
        self.state.off_route_app_ids = snapshot.off_route_app_ids;
        prepend_alerts(&mut self.state.alerts, snapshot.emitted_alerts);
    }

    /// 处理一次旁路巡检结果。
    pub(super) fn handle_bypass_scan_result(&mut self, result: BypassScanResult) {
        self.state.bypass_findings = result.findings;
        self.state.last_bypass_scan_at = Some(result.scanned_at);
        prepend_alerts(&mut self.state.alerts, result.emitted_alerts);
    }

    /// 立即执行一次旁路直连巡检。
    pub fn run_bypass_scan_now(&mut self) {
        let apps = self.state.apps.clone();
        let api_url = self.state.settings.clash_api_url.clone();
        match self.backends.probe.run_bypass_scan(&apps, &api_url) {
            Ok(result) => self.handle_bypass_scan_result(result),
            Err(error) if error.is_not_integrated() => {}
            Err(error) => self.report_error("旁路巡检失败", &error),
        }
    }

    /// 运行一次出口 IP 探针并刷新告警。
    pub fn run_egress_probe(&mut self) {
        let expected = self.state.settings.expected_egress_ip.trim().to_string();
        match self.backends.probe.run_egress_probe(&expected) {
            Ok(result) => {
                self.state.last_probe_result = Some(result);
                self.refresh_alerts();
            }
            Err(error) if error.is_not_integrated() => {}
            Err(error) => self.report_error("出口 IP 探针运行失败", &error),
        }
    }

    /// 下发配置所依赖的条件自上次下发后是否发生变化。
    fn guardian_sync_needed(&self) -> bool {
        let Some(synced) = self.last_synced else {
            return false;
        };
        let health = &self.state.health;
        let current = SyncedFlags {
            vpn_healthy: health.is_vpn_active() && health.is_rule_mode()
                && !self.state.is_transition_blocking,
            rules_valid: health.rules_valid,
            outbound_valid: health.outbound_safety.is_valid(),
            line_down_blocked: self.state.live_vpn.line_down_blocked
                || self.state.is_smart_node_unsafe_selection,
            transition_blocking: self.state.is_transition_blocking,
        };
        current != synced
    }
}

#[cfg(test)]
mod tests {
    use rf_core::models::{AlertRecord, AlertType, ClashProxyInfo};
    use super::*;

    fn alert(detail: &str) -> AlertRecord {
        AlertRecord { id: 0, timestamp: 0, app_id: None, alert_type: AlertType::OffRoute, detail: String::from(detail) }
    }

    fn proxy(name: &str) -> ClashProxyInfo {
        ClashProxyInfo {
            name: String::from(name),
            proxy_type: String::from("wireguard"),
            now: None,
            all: None,
            udp: None,
        }
    }

    #[test]
    fn due_logic_handles_first_run_and_elapsed_time() {
        assert!(is_due(1000, None, 500));
        assert!(is_due(1500, Some(1000), 500));
        assert!(!is_due(1499, Some(1000), 500));
        // 时钟回拨时保守地视为未到期。
        assert!(!is_due(5, Some(10), 500));
    }

    #[test]
    fn new_alerts_go_to_the_front_and_the_list_is_capped() {
        let mut alerts = vec![alert("old")];
        prepend_alerts(&mut alerts, vec![alert("first"), alert("second")]);
        let details: Vec<&str> = alerts.iter().map(|a| a.detail.as_str()).collect();
        assert_eq!(details, vec!["first", "second", "old"]);

        let many: Vec<AlertRecord> = (0..MAX_ALERTS + 25).map(|i| alert(&i.to_string())).collect();
        prepend_alerts(&mut alerts, many);
        assert_eq!(alerts.len(), MAX_ALERTS);
    }

    #[test]
    fn proxy_change_detection_compares_maps() {
        let mut previous = std::collections::BTreeMap::new();
        previous.insert(String::from("a"), proxy("a"));
        let same = previous.clone();
        assert!(!live_proxies_changed(&previous, &same));

        let mut next = previous.clone();
        next.insert(String::from("b"), proxy("b"));
        assert!(live_proxies_changed(&previous, &next));
    }
}
