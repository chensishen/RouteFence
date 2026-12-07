//! 界面模块（`egui`）。所有显示用的字符串与颜色计算都在纯函数中完成并有单元测试；
//! 这里只保存界面本地状态（输入框、确认框等），业务数据全部来自 [`crate::app::AppState`]。

pub mod app_metrics;
pub mod apps;
pub mod apps_detail;
pub mod diagnostics;
#[cfg(test)]
mod diagnostics_tests;
pub mod formatting;
pub mod main_window;
pub mod onboarding;
pub mod settings;
pub mod settings_outbound;
pub mod stats;
pub mod widgets;

use crate::app::AppCoordinator;

/// 界面本地状态：输入框内容与确认对话框开关。
#[derive(Debug)]
pub struct UiState {
    /// 是否需要显示四步配置向导。
    pub show_wizard: bool,
    /// 向导内的当前输入（与设置页共用同一批字段）。
    pub api_url_input: String,
    pub outbound_input: String,
    pub expected_ip_input: String,
    pub manual_secret_input: String,
    pub extra_path_input: String,
    /// 确认对话框。
    pub confirm_clear_stats: bool,
    pub confirm_clear_alerts: bool,
    pub confirm_revoke_guardian: bool,
    /// 待确认移除的应用 ID。
    pub confirm_remove_app: Option<String>,
    /// 覆写片段是否刚被复制。
    pub snippet_copied: bool,
    /// 向导中一键修补是否已成功。
    pub wizard_patched: bool,
    /// 详情页的统计区间。
    pub detail_range: rf_core::models::StatsRange,
    /// 详情页指标缓存对应的键（应用 ID 与统计区间）。
    pub detail_key: String,
    /// 详情页指标缓存。
    pub detail_metrics: Option<crate::app::AppDetailMetrics>,
}

impl Default for UiState {
    fn default() -> Self {
        Self {
            show_wizard: false,
            api_url_input: String::new(),
            outbound_input: String::new(),
            expected_ip_input: String::new(),
            manual_secret_input: String::new(),
            extra_path_input: String::new(),
            confirm_clear_stats: false,
            confirm_clear_alerts: false,
            confirm_revoke_guardian: false,
            confirm_remove_app: None,
            snippet_copied: false,
            wizard_patched: false,
            detail_range: rf_core::models::StatsRange::Today,
            detail_key: String::new(),
            detail_metrics: None,
        }
    }
}

impl UiState {
    /// 从协调器同步输入框的初始内容（切换页面或首次打开时调用）。
    pub fn reset_inputs(&mut self, coordinator: &AppCoordinator) {
        self.api_url_input = coordinator.state.settings.clash_api_url.clone();
        self.outbound_input = coordinator.state.settings.wg_outbound_name.clone();
        self.expected_ip_input = coordinator.state.settings.expected_egress_ip.clone();
        self.manual_secret_input.clear();
        self.extra_path_input.clear();
    }
}
