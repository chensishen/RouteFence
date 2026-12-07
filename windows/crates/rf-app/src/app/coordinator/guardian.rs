//! 围栏守护服务的生命周期与配置下发（对应 macOS 版协调器的"Guardian Lifecycle"部分）。

use rf_core::models::{AppSettings, CoreDownAction};
use rf_proto::{GuardianAppEntry, GuardianConfig, GuardianState, GuardianStatus};

use crate::integration::{GuardianInstallState, IntegrationError};

use super::{AppCoordinator, SyncedFlags};

/// 下发给守护进程的配置所依赖的条件是否要求守护进程参与断网。
pub fn protection_needs_guardian(
    settings: &AppSettings,
    transition_blocking: bool,
    vpn_active: bool,
    rule_mode: bool,
    rules_valid: bool,
    outbound_valid: bool,
    line_blocked: bool,
) -> bool {
    settings.master_enabled
        && settings.on_core_down == CoreDownAction::BlockNetwork
        && (transition_blocking
            || !vpn_active
            || !rule_mode
            || !rules_valid
            || !outbound_valid
            || line_blocked)
}

/// 守护进程上报了错误、且围栏保护当前依赖守护进程时，需要向用户显示的错误信息。
pub fn guardian_error_to_surface(
    needs_guardian: bool,
    guardian_status: Option<&GuardianStatus>,
) -> Option<String> {
    let status = guardian_status?;
    if !needs_guardian || status.state == GuardianState::Blocking {
        return None;
    }
    let error = status.last_error.as_deref().unwrap_or("").trim();
    if error.is_empty() {
        return None;
    }
    Some(format!("围栏守护异常：{error}"))
}

/// 两个状态除更新时间外是否相同（避免每两秒重绘一次界面）。
pub fn status_equivalent_ignoring_timestamp(left: Option<&GuardianStatus>, right: &GuardianStatus) -> bool {
    match left {
        None => false,
        Some(left) => {
            left.state == right.state
                && left.daemon_pid == right.daemon_pid
                && left.mihomo_pid == right.mihomo_pid
                && left.tun_active == right.tun_active
                && left.binary_version == right.binary_version
                && left.last_error == right.last_error
        }
    }
}

impl AppCoordinator {
    /// 刷新守护服务的安装状态。
    pub fn refresh_guardian_install_state(&mut self) {
        self.state.guardian_install_state = self.backends.guardian.install_state();
    }

    /// 当前条件下是否需要守护进程参与断网保护。
    fn needs_guardian(&self) -> bool {
        let settings = &self.state.settings;
        let health = &self.state.health;
        protection_needs_guardian(
            settings,
            self.state.is_transition_blocking,
            health.is_vpn_active(),
            health.is_rule_mode(),
            health.rules_valid,
            health.outbound_safety.is_valid(),
            self.state.live_vpn.line_down_blocked || self.state.is_smart_node_unsafe_selection,
        )
    }

    /// 根据守护进程状态更新需要显示的错误信息。
    fn surface_guardian_error(&mut self) {
        let message = guardian_error_to_surface(self.needs_guardian(), self.state.guardian_status.as_ref());
        match message {
            Some(message) => {
                if self.state.last_error_message.is_none() {
                    self.state.last_error_message = Some(message);
                }
            }
            None => {
                if self
                    .state
                    .last_error_message
                    .as_deref()
                    .is_some_and(|message| message.starts_with("围栏守护异常："))
                {
                    self.state.last_error_message = None;
                }
            }
        }
    }

    /// 组装下发给守护进程的配置。
    fn guardian_config(&self) -> GuardianConfig {
        let settings = &self.state.settings;
        let health = &self.state.health;
        let effective_master = settings.master_enabled
            && settings.on_core_down == CoreDownAction::BlockNetwork;
        let transition_active = self.state.is_transition_blocking;
        let line_blocked = self.state.live_vpn.line_down_blocked
            || self.state.is_smart_node_unsafe_selection;

        GuardianConfig {
            master_enabled: effective_master,
            allow_lan: settings.allow_lan,
            apps: self.state.apps.iter().map(GuardianAppEntry::from).collect(),
            vpn_healthy: health.is_vpn_active() && health.is_rule_mode() && !transition_active,
            clash_api_url: settings.clash_api_url.clone(),
            expected_rule_providers_healthy: health.rules_valid
                && health.outbound_safety.is_valid()
                && !line_blocked
                && !transition_active,
            flush_dns_nonce: 0,
            transition_blocking: transition_active,
        }
    }

    /// 立即向守护进程下发配置。`force_flush_dns` 为 `true` 时随后请求刷新系统 DNS。
    ///
    /// 返回是否成功。守护服务未安装，或操作尚未接入后端时返回 `false`。
    pub fn sync_guardian_now(&mut self, force_flush_dns: bool) -> bool {
        self.refresh_guardian_install_state();
        if self.state.guardian_install_state == GuardianInstallState::NotInstalled {
            self.state.guardian_status = None;
            return false;
        }
        if !self.backends.guardian.is_running()
            && self.backends.guardian.start().is_err()
        {
            self.state.guardian_status = None;
            return false;
        }

        let config = self.guardian_config();
        match self.backends.guardian.sync_config(&config) {
            Ok(status) => {
                self.last_synced = Some(SyncedFlags {
                    vpn_healthy: config.vpn_healthy,
                    rules_valid: self.state.health.rules_valid,
                    outbound_valid: self.state.health.outbound_safety.is_valid(),
                    line_down_blocked: self.state.live_vpn.line_down_blocked,
                    transition_blocking: config.transition_blocking,
                });
                self.state.guardian_status = Some(if force_flush_dns {
                    self.backends.guardian.flush_dns().unwrap_or(status)
                } else {
                    status
                });
                self.surface_guardian_error();
                true
            }
            Err(error) => {
                self.state.guardian_status = None;
                if !error.is_not_integrated() {
                    self.surface_guardian_error();
                }
                false
            }
        }
    }

    /// 周期性读取守护进程状态；与上次不同或读取失败时重新下发配置。
    pub fn poll_guardian(&mut self) {
        if self.state.guardian_install_state == GuardianInstallState::NotInstalled {
            return;
        }
        match self.backends.guardian.status() {
            Ok(status) => {
                if !status_equivalent_ignoring_timestamp(self.state.guardian_status.as_ref(), &status) {
                    self.state.guardian_status = Some(status);
                    self.surface_guardian_error();
                }
            }
            Err(error) if error.is_not_integrated() => {}
            Err(_) => {
                self.sync_guardian_now(false);
            }
        }
    }

    /// 安装守护服务（需要管理员授权）。
    pub fn authorize_guardian(&mut self) {
        self.state.last_error_message = None;
        match self.backends.guardian.install() {
            Ok(()) => {
                self.refresh_guardian_install_state();
                let _ = self.backends.guardian.start();
                self.sync_guardian_now(false);
                self.show_notice(String::from("围栏守护服务已安装并启动"));
            }
            Err(error) => {
                self.refresh_guardian_install_state();
                self.state.last_error_message =
                    Some(format!("围栏守护服务安装失败：{error}"));
            }
        }
    }

    /// 卸载守护服务并清理特权文件（需要管理员授权）。
    pub fn revoke_guardian(&mut self) {
        self.state.last_error_message = None;
        match self.backends.guardian.revoke() {
            Ok(()) => {
                self.state.guardian_status = None;
                self.last_synced = None;
                self.refresh_guardian_install_state();
                self.show_notice(String::from("已卸载围栏守护服务并清理全部特权文件"));
            }
            Err(error) => {
                self.state.last_error_message =
                    Some(format!("卸载围栏守护服务失败：{error}"));
            }
        }
    }

    /// 把错误转换为适合直接显示的文字。
    pub(super) fn describe(error: &IntegrationError) -> String {
        error.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocking_status(error: Option<&str>) -> GuardianStatus {
        GuardianStatus {
            state: GuardianState::Blocking,
            last_error: error.map(String::from),
            ..GuardianStatus::new()
        }
    }

    #[test]
    fn guardian_is_needed_whenever_clash_rules_alone_cannot_protect() {
        let settings = AppSettings::default();
        assert!(protection_needs_guardian(&settings, false, false, true, true, true, false));
        assert!(protection_needs_guardian(&settings, false, true, true, false, true, false));
        assert!(protection_needs_guardian(&settings, true, true, true, true, true, false));
        assert!(!protection_needs_guardian(&settings, false, true, true, true, true, false));

        let paused = AppSettings { master_enabled: false, ..AppSettings::default() };
        assert!(!protection_needs_guardian(&paused, false, false, true, true, true, false));

        let weak = AppSettings { on_core_down: CoreDownAction::DisconnectOnly, ..AppSettings::default() };
        assert!(!protection_needs_guardian(&weak, false, false, true, true, true, false));
    }

    #[test]
    fn daemon_errors_are_surfaced_only_when_protection_depends_on_it() {
        let status = blocking_status(Some("WFP 会话丢失"));
        assert_eq!(guardian_error_to_surface(true, Some(&status)), None);

        let mut paused = blocking_status(None);
        paused.state = GuardianState::Paused;
        paused.last_error = Some(String::from("  服务启动失败  "));
        assert_eq!(
            guardian_error_to_surface(true, Some(&paused)).as_deref(),
            Some("围栏守护异常：服务启动失败")
        );
        assert_eq!(guardian_error_to_surface(false, Some(&paused)), None);
        assert_eq!(guardian_error_to_surface(true, None), None);

        paused.last_error = Some(String::from("   "));
        assert_eq!(guardian_error_to_surface(true, Some(&paused)), None);
    }

    #[test]
    fn status_comparison_ignores_the_timestamp() {
        let first = blocking_status(None);
        let mut later = first.clone();
        later.updated_at = first.updated_at + 2000;
        assert!(status_equivalent_ignoring_timestamp(Some(&first), &later));

        later.state = GuardianState::Paused;
        assert!(!status_equivalent_ignoring_timestamp(Some(&first), &later));
        assert!(!status_equivalent_ignoring_timestamp(None, &later));
    }
}
