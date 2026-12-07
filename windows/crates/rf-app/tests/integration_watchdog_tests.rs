//! `RealWatchdog` 的真实后端集成测试：用一个返回固定健康数据的 `ClashProbes` 实现驱动
//! `WatchdogService`，验证适配层能把看门狗回调转换成集成层的 `WatchdogEvent`。

use std::collections::BTreeMap;
use std::sync::Arc;

use rf_app::integration::backends::RealWatchdog;
use rf_app::integration::{Watchdog, WatchdogEvent};
use rf_core::models::{
    AppSettings, ClashConfig, ClashProxyInfo, ClashRuleProvidersResponse, ClashRulesResponse,
    ClashTUNConfig,
};
use rf_core::watchdog::service::{ClashProbeError, ClashProbes};

/// 返回固定健康数据的探测实现（控制口可达、Rule 模式、TUN 已启用）。
struct HealthyProbes;

impl ClashProbes for HealthyProbes {
    fn get_config(&self) -> Result<ClashConfig, ClashProbeError> {
        Ok(ClashConfig {
            mode: Some(String::from("rule")),
            ipv6: Some(false),
            find_process_mode: Some(String::from("always")),
            allow_lan: Some(false),
            tun: Some(ClashTUNConfig {
                enable: Some(true),
                ..ClashTUNConfig::default()
            }),
            dns: None,
        })
    }

    fn get_rules(&self) -> Result<ClashRulesResponse, ClashProbeError> {
        Ok(ClashRulesResponse::default())
    }

    fn get_rule_providers(&self) -> Result<ClashRuleProvidersResponse, ClashProbeError> {
        Ok(ClashRuleProvidersResponse::default())
    }

    fn get_proxies(&self) -> Result<BTreeMap<String, ClashProxyInfo>, ClashProbeError> {
        Ok(BTreeMap::new())
    }

    fn measure_proxy_delay(&self, _name: &str, _test_url: &str, _timeout_ms: i64) -> Result<i64, ClashProbeError> {
        Ok(10)
    }

    fn close_all_connections(&self) -> Result<(), ClashProbeError> {
        Ok(())
    }
}

#[test]
fn poll_produces_health_updated_event() {
    let settings = AppSettings {
        wg_outbound_name: String::from("WG-Node"),
        ..AppSettings::default()
    };

    let probes: Arc<dyn ClashProbes> = Arc::new(HealthyProbes);
    let mut watchdog = RealWatchdog::new(settings, Some(probes));

    let events = watchdog.poll();
    assert!(
        events.iter().any(|event| matches!(event, WatchdogEvent::HealthUpdated(_, _))),
        "巡检应发出 HealthUpdated 事件，实际：{events:?}"
    );

    // 控制口可达应反映到底层看门狗的健康快照中。
    assert!(watchdog.service().health().core_reachable);
}

#[test]
fn configure_and_reload_hooks_do_not_panic() {
    let settings = AppSettings::default();
    let probes: Arc<dyn ClashProbes> = Arc::new(HealthyProbes);
    let mut watchdog = RealWatchdog::new(settings.clone(), Some(probes));

    watchdog.configure(
        &rf_app::integration::WatchdogContext {
            settings,
            apps: Vec::new(),
        },
        true,
    );
    watchdog.set_expected_rule_counts(1, 1);
    watchdog.set_config_reloading(true);
    watchdog.set_config_reloading(false);
    let _ = watchdog.poll();
}
