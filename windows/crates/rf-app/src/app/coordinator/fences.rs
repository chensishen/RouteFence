//! 围栏规则集的生成与围栏开关（对应 macOS 版协调器的"Rule Generation"与"Unified Switches"部分）。

use rf_core::models::{CoreDownAction, ManagedApp};
use rf_core::AppPathMatcher;
use rf_core::rules::rule_generator::{GeneratedRuleSets, RuleGenerator};

use crate::integration::{PatchRequest, WatchdogContext};

use super::AppCoordinator;

impl AppCoordinator {
    /// 当前设置下的围栏双规则集。
    pub fn build_current_rule_sets(&self) -> GeneratedRuleSets {
        let force_block_all = self.state.live_vpn.line_down_blocked
            || self.state.is_smart_node_unsafe_selection;
        RuleGenerator::generate(
            &self.state.apps,
            self.state.settings.master_enabled,
            self.state.settings.block_all_managed,
            force_block_all,
            None,
        )
    }

    /// 看门狗使用的当前配置。
    pub(super) fn watchdog_context(&self) -> WatchdogContext {
        WatchdogContext {
            settings: self.state.settings.clone(),
            apps: self.state.apps.clone(),
        }
    }

    /// 把规则集的预期条数同步给看门狗。
    pub(super) fn sync_expected_rule_counts(&mut self) {
        let rule_sets = self.build_current_rule_sets();
        let master = self.state.settings.master_enabled;
        let blocking = self.state.settings.block_all_managed
            || self.state.live_vpn.line_down_blocked
            || self.state.is_smart_node_unsafe_selection;
        let managed = if master { rule_sets.managed_rules.len() } else { 0 };
        let block = if master && blocking { rule_sets.block_rules.len() } else { 0 };
        self.backends.watchdog.set_expected_rule_counts(managed, block);
    }

    /// 按当前规则集修补 Clash 配置（离线时只写磁盘）。
    pub(super) fn sync_rules_to_clash(&mut self) {
        let request = PatchRequest {
            rule_sets: self.build_current_rule_sets(),
            outbound: self.state.settings.wg_outbound_name.trim().to_string(),
            allow_lan: self.state.settings.allow_lan,
        };
        if let Err(error) = self.backends.clash.apply_and_reload(&request) {
            // Clash 离线时仅更新磁盘上的持久化配置，不显示错误。
            if self.backends.clash.patch_files_on_disk(&request).is_err() && !error.is_not_integrated()
            {
                self.state.last_error_message = Some(format!("同步 Clash 规则失败：{error}"));
            }
        }
        self.backends.watchdog.configure(
            &self.watchdog_context(),
            self.state.settings.has_configured_outbound(),
        );
        self.sync_expected_rule_counts();
    }

    /// 关闭围栏内应用的现有连接。
    pub(super) fn close_connections_for_apps(&mut self, app_ids: &[String]) {
        let Ok(connections) = self.backends.clash.fetch_connections() else {
            return;
        };
        let targets: Vec<ManagedApp> =
            self.state.apps.iter().filter(|app| app_ids.contains(&app.id)).cloned().collect();
        for connection in connections {
            let matched = targets.iter().find(|app| {
                AppPathMatcher::matches_app(&connection.process_path, app)
                    || (!connection.process_name.is_empty()
                        && app.exe_path.rsplit('\\').next() == Some(connection.process_name.as_str()))
            });
            if matched.is_some() {
                let _ = self.backends.clash.close_connection(&connection.id);
            }
        }
    }

    pub(super) fn enabled_app_ids(&self) -> Vec<String> {
        self.state.apps.iter().filter(|app| app.enabled).map(|app| app.id.clone()).collect()
    }

    /// 切换围栏总开关。
    pub fn toggle_master_enabled(&mut self, enabled: bool) {
        if self.state.settings.master_enabled == enabled {
            return;
        }
        self.state.settings.master_enabled = enabled;
        let affected = self.enabled_app_ids();
        if !enabled {
            self.state.is_smart_node_unsafe_selection = false;
            self.state.smart_node_unsafe_reason = None;
            self.persist_settings();
            self.backends.watchdog.configure(&self.watchdog_context(), false);
            self.sync_guardian_now(true);
            self.sync_rules_to_clash();
            self.close_connections_for_apps(&affected);
        } else {
            self.persist_settings();
            self.sync_rules_to_clash();
            self.close_connections_for_apps(&affected);
        }
        self.backends.watchdog.configure(
            &self.watchdog_context(),
            self.state.settings.has_configured_outbound(),
        );
        self.sync_guardian_now(true);
    }

    /// 切换专属线路开关。
    pub fn toggle_line_enabled(&mut self, enabled: bool) {
        if self.state.settings.line_enabled() == enabled {
            return;
        }
        self.state.settings.set_line_enabled(enabled);
        self.persist_settings();
        let affected = self.enabled_app_ids();
        if enabled {
            self.sync_expected_rule_counts();
            self.sync_rules_to_clash();
            self.close_connections_for_apps(&affected);
            self.sync_guardian_now(true);
        } else {
            self.sync_rules_to_clash();
            self.close_connections_for_apps(&affected);
            self.sync_guardian_now(false);
        }
    }

    /// 更新"保护失效动作"策略。
    pub fn set_core_down_action(&mut self, action: CoreDownAction) {
        if self.state.settings.on_core_down == action {
            return;
        }
        self.state.settings.on_core_down = action;
        self.persist_settings();
        self.sync_guardian_now(false);
    }
}

