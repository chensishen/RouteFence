//! 诊断页健康检查清单的单元测试。

#[cfg(test)]
mod tests {
    use crate::app::AppCoordinator;
    use crate::integration::backends;

    use crate::ui::diagnostics::*;

    #[test]
    fn checklist_has_eight_checks_with_titles() {
        let coordinator = AppCoordinator::new(backends());
        let checks = health_checks(&coordinator);
        assert_eq!(checks.len(), 8);
        assert!(checks.iter().all(|check| !check.title.is_empty()));
        // 默认状态：内核不可达，检查项为未通过。
        assert!(!checks[0].ok);
        assert!(checks[0].detail.contains("连续失败"));
    }

    #[test]
    fn healthy_state_passes_core_and_rule_checks() {
        let mut coordinator = AppCoordinator::new(backends());
        let state = &mut coordinator.state;
        state.health.core_reachable = true;
        state.health.mode = String::from("rule");
        state.health.rules_valid = true;
        state.health.tun_config_enabled = true;
        state.health.tun_interface_active = true;
        state.health.outbound_safety = rf_core::models::OutboundSafetyStatus::ValidProxyLeaf;
        state.health.dns_respect_rules = true;

        let checks = health_checks(&coordinator);
        assert!(checks[0].ok && checks[1].ok && checks[2].ok && checks[3].ok && checks[4].ok);
        assert!(checks[5].ok && checks[6].ok);
        assert!(!checks[7].ok, "未安装守护服务时最后一项应未通过");
    }
}
