//! 应用协调器：持有后端与状态，执行需要调用后端的操作。
//!
//! 移植自 macOS 版 `AppCoordinator`。界面只调用这里的方法，不直接接触后端。
//! macOS 版用 Swift 并发（`async`）交错执行各步骤；这里改为同步调用，
//! 每个操作一次性完成，保证操作期间的先后顺序（例如先封闭再切换）不被打断。

use rf_core::models::{AlertRecord, AlertType};
use crate::integration::{Backends, IntegrationError, WatchdogContext};

use super::state::AppState;

mod apps_admin;

pub use apps_admin::AddAppError;
mod discovery;
mod fences;
mod guardian;
mod polling;
mod settings_ops;
pub mod stats;

/// 应用协调器。
pub struct AppCoordinator {
    backends: Backends,
    pub state: AppState,
    /// 下一次巡检的时间（Unix 毫秒）；为 `None` 表示尚未安排。
    pub next_poll_ms: Option<u64>,
    discovered_secret: String,
    /// 上次成功向守护进程下发配置时各项条件的取值，变化时需要重新下发。
    last_synced: Option<SyncedFlags>,
    last_summary_refresh_ms: Option<u64>,
    notice_shown_at_ms: Option<u64>,
}

/// 下发给守护进程的配置所依赖的条件。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SyncedFlags {
    vpn_healthy: bool,
    rules_valid: bool,
    outbound_valid: bool,
    line_down_blocked: bool,
    transition_blocking: bool,
}

impl AppCoordinator {
    /// 用一组后端创建协调器。
    pub fn new(backends: Backends) -> Self {
        Self {
            backends,
            state: AppState::default(),
            next_poll_ms: None,
            discovered_secret: String::new(),
            last_synced: None,
            last_summary_refresh_ms: None,
            notice_shown_at_ms: None,
        }
    }

    /// 读取持久化数据并启动巡检。
    pub fn start(&mut self) {
        match self.backends.store.load_settings() {
            Ok(settings) => self.state.settings = settings,
            Err(error) => self.report_error("读取本机配置失败", &error),
        }
        match self.backends.store.load_apps() {
            Ok(apps) => self.state.apps = apps,
            Err(error) => self.report_error("读取本机配置失败", &error),
        }
        if self.state.selected_app_id.is_none() {
            self.state.selected_app_id = self.state.apps.first().map(|app| app.id.clone());
        }
        self.load_manual_secret_flag();
        if let Ok(alerts) = self.backends.store.recent_alerts(150) {
            self.state.alerts = alerts;
        }
        self.state.guardian_install_state = self.backends.guardian.install_state();
        self.run_auto_discovery(None);
        self.configure_watchdog();
        self.refresh_proxies(true);
        self.refresh_today_summaries();
        self.refresh_stats(self.state.selected_stats_range);
        self.sync_guardian_now(false);
    }

    /// 配置看门狗，使其按当前设置巡检。
    fn configure_watchdog(&mut self) {
        let context = WatchdogContext {
            settings: self.state.settings.clone(),
            apps: self.state.apps.clone(),
        };
        self.backends.watchdog.configure(&context, self.state.settings.has_configured_outbound());
        self.sync_expected_rule_counts();
    }

    fn report_error(&mut self, prefix: &str, error: &IntegrationError) {
        self.state.last_error_message = Some(format!("{prefix}：{error}"));
    }

    /// 显示一条操作完成的提示。
    pub fn show_notice(&mut self, message: impl Into<String>) {
        self.state.banner_notice = Some(message.into());
    }

    /// 清除当前的操作提示与错误信息。
    pub fn dismiss_messages(&mut self) {
        self.state.banner_notice = None;
        self.state.last_error_message = None;
    }

    /// 把设置写入持久化存储；失败时显示错误。
    pub fn persist_settings(&mut self) {
        if let Err(error) = self.backends.store.save_settings(&self.state.settings) {
            self.report_error("保存设置失败", &error);
        }
    }

    /// 记录一条告警，并保持列表不超过 200 条。
    fn record_alert(&mut self, alert_type: AlertType, detail: String) {
        let record = AlertRecord {
            id: 0,
            timestamp: crate::ui::formatting::now(),
            app_id: None,
            alert_type,
            detail,
        };
        let stored = self.backends.store.insert_alert(&record).unwrap_or(record);
        self.state.alerts.insert(0, stored);
        if self.state.alerts.len() > 200 {
            self.state.alerts.truncate(200);
        }
    }
}

