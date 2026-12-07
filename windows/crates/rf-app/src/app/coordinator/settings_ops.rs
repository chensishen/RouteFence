//! 设置项修改、手动密钥与覆写片段（对应 macOS 版协调器的设置相关入口）。

use super::AppCoordinator;

impl AppCoordinator {
    /// 更新"放行局域网"并重新同步规则。
    pub fn set_allow_lan(&mut self, allow_lan: bool) {
        if self.state.settings.allow_lan == allow_lan {
            return;
        }
        self.state.settings.allow_lan = allow_lan;
        self.persist_settings();
        self.sync_rules_to_clash();
        self.sync_guardian_now(false);
    }

    /// 保存预期公网出口 IP。
    pub fn set_expected_egress_ip(&mut self, ip: String) {
        let trimmed = ip.trim().to_string();
        self.state.settings.expected_egress_ip = trimmed.clone();
        self.persist_settings();
        self.show_notice(if trimmed.is_empty() {
            String::from("已清空预期出口 IP")
        } else {
            format!("已保存预期出口 IP：{trimmed}")
        });
    }

    /// 开启或关闭"智能跟随 Clash 当前代理节点"。
    pub fn set_auto_follow_active_node(&mut self, enabled: bool) {
        if self.state.settings.auto_follow_active_node == enabled {
            return;
        }
        self.state.settings.auto_follow_active_node = enabled;
        self.persist_settings();
        self.show_notice(if enabled {
            String::from("已开启智能识别并跟随 Clash 当前代理节点")
        } else {
            String::from("已关闭智能跟随，严格锁定当前指定的独立代理节点")
        });
    }

    /// 保存或清除手动 Clash 控制口密钥；空字符串表示清除。
    pub fn save_manual_clash_secret(&mut self, secret: &str) {
        let trimmed = secret.trim();
        let result = if trimmed.is_empty() {
            self.backends.store.delete_manual_secret()
        } else {
            self.backends.store.save_manual_secret(trimmed)
        };
        match result {
            Ok(()) => {
                self.state.has_manual_secret = !trimmed.is_empty();
                self.show_notice(if trimmed.is_empty() {
                    String::from("已清除手动密钥，将自动读取客户端配置文件密钥")
                } else {
                    String::from("手动 Clash 密钥已加密保存")
                });
                self.refresh_proxies(true);
            }
            Err(error) if error.is_not_integrated() => {
                self.state.last_error_message = Some(String::from("功能尚未接入：手动密钥存储"));
            }
            Err(error) => self.report_error("保存手动密钥失败", &error),
        }
    }

    /// 生成当前设置对应的覆写片段。
    pub fn current_override_snippet(&mut self) -> String {
        let rule_sets = self.build_current_rule_sets();
        match self.backends.clash.override_snippet(&self.state.settings, &rule_sets) {
            Ok(snippet) => snippet,
            Err(error) if error.is_not_integrated() => format!("# {error}"),
            Err(error) => format!("# 生成覆写片段失败：{error}"),
        }
    }

    /// 启动时读取手动密钥标记。
    pub(super) fn load_manual_secret_flag(&mut self) {
        if let Ok(Some(secret)) = self.backends.store.load_manual_secret() {
            self.state.has_manual_secret = !secret.trim().is_empty();
        }
    }
}

impl AppCoordinator {
    /// 完成（或跳过）四步配置向导。
    pub fn complete_onboarding(&mut self) {
        self.state.settings.onboarding_completed = true;
        self.state.wizard.finish();
        self.persist_settings();
        self.backends.watchdog.configure(
            &self.watchdog_context(),
            self.state.settings.has_configured_outbound(),
        );
        self.sync_guardian_now(false);
    }
}
