//! 移植自 `Tests/RouteGuardTests/WatchdogLineHealthTests.swift` 中与 `WatchdogService`
//! 线路健康状态机相关的用例。
//!
//! 说明：Swift 原文件还包含 `CoreProcessMonitor`、`ProcessController`、`GuardianIPCClient`、
//! `GuardianInstaller` 的用例——那些分别由 `watchdog_core_process_monitor_tests.rs`、
//! `watchdog_process_tests.rs` 覆盖或属于 guardian 任务范围（本任务不实现），故此处不重复。
//! Swift 的 `MockWatchdogClashClient` / `EventRecorder` 以 Rust 的 `MockProbes` / `TestEvents`
//! 复刻；规则校验与出站分类通过 `MockRuleValidation`（`RuleValidation` trait 的测试实现）提供。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rf_core::models::{
    AccessMode, AppSettings, ClashConfig, ClashDNSConfig, ClashProxyInfo, ClashRule,
    ClashRuleProvider, ClashRuleProvidersResponse, ClashRulesResponse, ClashTUNConfig, CoreDownAction,
    HealthStatus, OutboundSafetyStatus, RuleOrderValidation,
};
use rf_core::verification::tun_inspector::{NetworkAdapter, TunProbe, TunProbeError};
use rf_core::watchdog::core_process_monitor::{CoreProcessSource, CoreProcessSourceError};
use rf_core::watchdog::service::{
    ClashProbeError, ClashProbes, LiveVPNStatus, RuleValidation, WatchdogConfig, WatchdogEvents,
    WatchdogService,
};

// ---------------------------------------------------------------------------
// Mock Clash 客户端（对应 Swift `MockWatchdogClashClient`）
// ---------------------------------------------------------------------------

struct MockState {
    config_error: Option<ClashProbeError>,
    proxies_error: Option<ClashProbeError>,
    config: ClashConfig,
    rules: Vec<ClashRule>,
    providers: BTreeMap<String, ClashRuleProvider>,
    proxies: BTreeMap<String, ClashProxyInfo>,
    delay_results: BTreeMap<String, Result<i64, ClashProbeError>>,
    delay_calls: usize,
    close_all_calls: usize,
}

struct MockProbes {
    state: Mutex<MockState>,
}

fn rule(rule_type: &str, payload: &str, proxy: &str) -> ClashRule {
    ClashRule {
        rule_type: rule_type.to_string(),
        payload: payload.to_string(),
        proxy: proxy.to_string(),
        size: None,
    }
}

fn proxy(name: &str, proxy_type: &str, all: Option<Vec<&str>>) -> ClashProxyInfo {
    ClashProxyInfo {
        name: name.to_string(),
        proxy_type: proxy_type.to_string(),
        now: None,
        all: all.map(|items| items.into_iter().map(str::to_string).collect()),
        udp: None,
    }
}

fn provider(name: &str, rule_count: i64) -> ClashRuleProvider {
    ClashRuleProvider {
        name: Some(name.to_string()),
        behavior: Some("classical".to_string()),
        rule_count: Some(rule_count),
        ..Default::default()
    }
}

impl MockProbes {
    fn new() -> Arc<Self> {
        let config = ClashConfig {
            mode: Some("rule".to_string()),
            ipv6: Some(false),
            find_process_mode: Some("always".to_string()),
            allow_lan: Some(false),
            tun: Some(ClashTUNConfig {
                enable: Some(true),
                stack: Some("gvisor".to_string()),
                auto_route: Some(true),
                dns_hijack: None,
            }),
            dns: Some(ClashDNSConfig {
                enable: Some(true),
                ipv6: Some(false),
                respect_rules: Some(true),
                ..Default::default()
            }),
        };
        let rules = vec![
            rule("IP-CIDR", "198.51.100.10/32", "DIRECT"),
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
            rule("MATCH", "", "DIRECT"),
        ];
        let providers = [
            ("managed-apps-block".to_string(), provider("managed-apps-block", 0)),
            ("managed-apps".to_string(), provider("managed-apps", 2)),
        ]
        .into_iter()
        .collect();
        let proxies = [
            proxy("US-Oregon-WG", "WireGuard", None),
            proxy("Auto", "URLTest", Some(vec!["US-Oregon-WG"])),
            proxy("SelectorGroup", "Selector", Some(vec!["US-Oregon-WG", "DIRECT"])),
            proxy("FallbackGroup", "Fallback", Some(vec!["US-Oregon-WG", "DIRECT"])),
            proxy("SS-Node", "Shadowsocks", None),
            proxy("US-Reality", "Vless", None),
            proxy("DIRECT", "Direct", None),
            proxy("REJECT", "Reject", None),
        ]
        .into_iter()
        .map(|info| (info.name.clone(), info))
        .collect();
        let delay_results = [
            ("https://www.gstatic.com/generate_204".to_string(), Ok(45i64)),
            ("http://cp.cloudflare.com/generate_204".to_string(), Ok(60i64)),
        ]
        .into_iter()
        .collect();
        Arc::new(Self {
            state: Mutex::new(MockState {
                config_error: None,
                proxies_error: None,
                config,
                rules,
                providers,
                proxies,
                delay_results,
                delay_calls: 0,
                close_all_calls: 0,
            }),
        })
    }

    fn set_config_error(&self, error: Option<ClashProbeError>) {
        self.state.lock().unwrap().config_error = error;
    }
    fn set_proxies_error(&self, error: Option<ClashProbeError>) {
        self.state.lock().unwrap().proxies_error = error;
    }
    fn set_rules(&self, rules: Vec<ClashRule>) {
        self.state.lock().unwrap().rules = rules;
    }
    fn set_delay_results(&self, results: BTreeMap<String, Result<i64, ClashProbeError>>) {
        self.state.lock().unwrap().delay_results = results;
    }
    fn delay_calls(&self) -> usize {
        self.state.lock().unwrap().delay_calls
    }
    fn close_all_calls(&self) -> usize {
        self.state.lock().unwrap().close_all_calls
    }
}

impl ClashProbes for MockProbes {
    fn get_config(&self) -> Result<ClashConfig, ClashProbeError> {
        let state = self.state.lock().unwrap();
        if let Some(error) = &state.config_error {
            return Err(error.clone());
        }
        Ok(state.config.clone())
    }
    fn get_rules(&self) -> Result<ClashRulesResponse, ClashProbeError> {
        Ok(ClashRulesResponse {
            rules: self.state.lock().unwrap().rules.clone(),
        })
    }
    fn get_rule_providers(&self) -> Result<ClashRuleProvidersResponse, ClashProbeError> {
        Ok(ClashRuleProvidersResponse {
            providers: self.state.lock().unwrap().providers.clone(),
        })
    }
    fn get_proxies(&self) -> Result<BTreeMap<String, ClashProxyInfo>, ClashProbeError> {
        let state = self.state.lock().unwrap();
        if let Some(error) = &state.proxies_error {
            return Err(error.clone());
        }
        Ok(state.proxies.clone())
    }
    fn measure_proxy_delay(
        &self,
        _name: &str,
        test_url: &str,
        _timeout_ms: i64,
    ) -> Result<i64, ClashProbeError> {
        let mut state = self.state.lock().unwrap();
        state.delay_calls += 1;
        state
            .delay_results
            .get(test_url)
            .cloned()
            .unwrap_or(Err(ClashProbeError::Timeout))
    }
    fn close_all_connections(&self) -> Result<(), ClashProbeError> {
        self.state.lock().unwrap().close_all_calls += 1;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 规则校验的测试实现（复刻生产 `RuleValidator` 的判定口径）
// ---------------------------------------------------------------------------

struct MockRuleValidation;

impl RuleValidation for MockRuleValidation {
    fn validate_rule_order(
        &self,
        rules: &[ClashRule],
        block_provider_name: &str,
        managed_provider_name: &str,
        _outbound_name: &str,
        _allow_lan: bool,
    ) -> RuleOrderValidation {
        let norm = |t: &str| t.to_uppercase().replace('-', "");
        let find = |payload: &str| {
            rules
                .iter()
                .position(|r| norm(&r.rule_type) == "RULESET" && r.payload == payload)
        };
        let block_idx = find(block_provider_name);
        let managed_idx = find(managed_provider_name);

        let mut issues: Vec<String> = Vec::new();
        let is_valid = match (block_idx, managed_idx) {
            (Some(b), Some(m)) if b < m => {
                let before_ok = rules[..b].iter().all(|r| {
                    norm(&r.rule_type) == "IPCIDR"
                        || norm(&r.rule_type) == "GEOIP"
                        || r.proxy.eq_ignore_ascii_case("DIRECT")
                });
                if before_ok {
                    true
                } else {
                    issues.push("阻断规则集之前存在非白名单规则".to_string());
                    false
                }
            }
            (None, _) => {
                issues.push("缺少阻断规则集".to_string());
                false
            }
            (_, None) => {
                issues.push("缺少围栏规则集".to_string());
                false
            }
            _ => {
                issues.push("阻断规则集必须位于围栏规则集之前".to_string());
                false
            }
        };
        RuleOrderValidation {
            is_valid,
            block_rule_index: block_idx,
            managed_rule_index: managed_idx,
            issues,
        }
    }

    fn validate_outbound_safety(
        &self,
        outbound_name: &str,
        proxies: &BTreeMap<String, ClashProxyInfo>,
    ) -> OutboundSafetyStatus {
        let name = outbound_name.trim();
        if name.is_empty() {
            return OutboundSafetyStatus::NotConfigured;
        }
        let Some(info) = proxies.get(name) else {
            return OutboundSafetyStatus::Missing(name.to_string());
        };
        if info.is_strategy_group() {
            return OutboundSafetyStatus::StrategyGroup {
                name: info.name.clone(),
                type_: info.proxy_type.clone(),
            };
        }
        if info.is_built_in_non_proxy() {
            return OutboundSafetyStatus::BuiltInNonProxy {
                name: info.name.clone(),
                type_: info.proxy_type.clone(),
            };
        }
        OutboundSafetyStatus::ValidProxyLeaf
    }
}

// ---------------------------------------------------------------------------
// 其它 mock 依赖
// ---------------------------------------------------------------------------

struct FakeTunProbe {
    adapters: Vec<NetworkAdapter>,
}

impl TunProbe for FakeTunProbe {
    fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError> {
        Ok(self.adapters.clone())
    }
}

struct MockCoreSource;

impl CoreProcessSource for MockCoreSource {
    fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct EventLog {
    block_events: Vec<(bool, Option<String>)>,
    auto_heal_events: Vec<Vec<String>>,
    alerts: Vec<(rf_core::models::AlertType, String)>,
    proxies: Vec<BTreeMap<String, ClashProxyInfo>>,
    client_switches: Vec<AccessMode>,
}

#[derive(Clone, Default)]
struct TestEvents {
    log: Arc<Mutex<EventLog>>,
}

impl WatchdogEvents for TestEvents {
    fn health_updated(&self, _health: &HealthStatus, _live: &LiveVPNStatus) {}
    fn block_state_changed(&self, blocked: bool, reason: Option<&str>) {
        self.log
            .lock()
            .unwrap()
            .block_events
            .push((blocked, reason.map(str::to_string)));
    }
    fn auto_heal_needed(&self, reasons: &[String]) {
        self.log.lock().unwrap().auto_heal_events.push(reasons.to_vec());
    }
    fn alert(&self, alert_type: rf_core::models::AlertType, detail: &str) {
        self.log
            .lock()
            .unwrap()
            .alerts
            .push((alert_type, detail.to_string()));
    }
    fn proxies_updated(&self, proxies: &BTreeMap<String, ClashProxyInfo>) {
        self.log.lock().unwrap().proxies.push(proxies.clone());
    }
    fn running_client_switch_detected(&self, mode: AccessMode) {
        self.log.lock().unwrap().client_switches.push(mode);
    }
}

// ---------------------------------------------------------------------------
// 测试辅助
// ---------------------------------------------------------------------------

fn make_settings(outbound: &str) -> AppSettings {
    AppSettings {
        wg_outbound_name: outbound.to_string(),
        on_core_down: CoreDownAction::BlockNetwork,
        allow_lan: false,
        master_enabled: true,
        block_all_managed: false,
        ..Default::default()
    }
}

fn utun_adapter() -> NetworkAdapter {
    NetworkAdapter {
        name: "utun5".to_string(),
        if_type: 131, // IF_TYPE_TUNNEL
        up: true,
        running: true,
        addresses: vec!["198.18.0.1".to_string()],
    }
}

fn make_service(
    settings: AppSettings,
    probes: Option<Arc<dyn ClashProbes>>,
    adapters: Vec<NetworkAdapter>,
    events: TestEvents,
    config: WatchdogConfig,
) -> WatchdogService {
    WatchdogService::new(
        settings,
        probes,
        Arc::new(MockRuleValidation),
        Arc::new(FakeTunProbe { adapters }),
        Arc::new(MockCoreSource),
        Arc::new(events),
        config,
    )
}

fn test_config() -> WatchdogConfig {
    WatchdogConfig {
        delay_probe_interval_secs: 1.0,
        reload_cooldown_secs: 6.0,
        auto_heal_cooldown_secs: 15.0,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[test]
fn effective_armed_auto_resumes_on_relaunch() {
    let configured = make_service(
        make_settings("US-Oregon-WG"),
        None,
        Vec::new(),
        TestEvents::default(),
        test_config(),
    );
    assert!(!configured.armed());
    assert!(configured.effective_armed());

    let unconfigured = make_service(
        make_settings(""),
        None,
        Vec::new(),
        TestEvents::default(),
        test_config(),
    );
    assert!(!unconfigured.armed());
    assert!(!unconfigured.effective_armed());
    unconfigured.arm();
    assert!(unconfigured.effective_armed());
}

#[test]
fn real_utun_overrides_stale_tun_enable() {
    let probes = MockProbes::new();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes),
        Vec::new(), // 没有活跃内核 utun！
        TestEvents::default(),
        test_config(),
    );

    let health = watchdog.poll_once(1000.0, false);
    assert!(health.core_reachable);
    assert!(health.tun_config_enabled);
    assert!(!health.tun_interface_active);
    assert!(!health.is_vpn_active());

    let live = watchdog.live_vpn_status();
    assert!(live.tun_config_enabled);
    assert!(!live.tun_interface_active);
    assert!(!live.is_vpn_active());
}

#[test]
fn reload_cooldown_suppresses_delay_probes() {
    let probes = MockProbes::new();
    probes.set_delay_results(
        [
            (
                "https://www.gstatic.com/generate_204".to_string(),
                Err(ClashProbeError::Http {
                    status_code: 504,
                    body: "reloading".to_string(),
                }),
            ),
            (
                "http://cp.cloudflare.com/generate_204".to_string(),
                Err(ClashProbeError::Http {
                    status_code: 504,
                    body: "reloading".to_string(),
                }),
            ),
        ]
        .into_iter()
        .collect(),
    );

    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes.clone()),
        vec![utun_adapter()],
        TestEvents::default(),
        test_config(),
    );

    let t0 = 2000.0_f64;
    watchdog.begin_config_reload(t0);

    let during = watchdog.poll_once(t0 + 0.5, true);
    assert_eq!(probes.delay_calls(), 0);
    assert!(during.outbound_delay_error.is_none());

    let reload_end = t0 + 1.0;
    watchdog.end_config_reload(reload_end);

    let at_59 = watchdog.poll_once(reload_end + 5.9, true);
    assert_eq!(probes.delay_calls(), 0);
    assert!(at_59.outbound_delay_error.is_none());

    probes.set_delay_results(
        [("https://www.gstatic.com/generate_204".to_string(), Ok(38i64))]
            .into_iter()
            .collect(),
    );
    let at_60 = watchdog.poll_once(reload_end + 6.0, true);
    assert_eq!(probes.delay_calls(), 1);
    assert_eq!(at_60.outbound_delay_ms, Some(38));
    assert!(at_60.outbound_delay_error.is_none());
}

#[test]
fn pure_wireguard_leaf_timeout_does_not_block_line() {
    let probes = MockProbes::new();
    let events = TestEvents::default();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes.clone()),
        vec![utun_adapter()],
        events.clone(),
        test_config(),
    );

    probes.set_delay_results(
        [
            (
                "https://www.gstatic.com/generate_204".to_string(),
                Err(ClashProbeError::Timeout),
            ),
            ("http://cp.cloudflare.com/generate_204".to_string(), Ok(77i64)),
        ]
        .into_iter()
        .collect(),
    );
    let fallback = watchdog.poll_once(3000.0, true);
    assert_eq!(fallback.outbound_delay_ms, Some(77));
    assert!(fallback.outbound_delay_error.is_none());
    assert!(!watchdog.line_down_blocked());

    probes.set_delay_results(
        [
            (
                "https://www.gstatic.com/generate_204".to_string(),
                Err(ClashProbeError::Timeout),
            ),
            (
                "http://cp.cloudflare.com/generate_204".to_string(),
                Err(ClashProbeError::Timeout),
            ),
        ]
        .into_iter()
        .collect(),
    );
    let timeout = watchdog.poll_once(3020.0, true);
    assert_eq!(timeout.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert_eq!(timeout.outbound_delay_ms, None);
    assert!(timeout.outbound_delay_error.is_some());
    assert!(!watchdog.line_down_blocked());
    assert_eq!(probes.close_all_calls(), 0);
    assert!(events.log.lock().unwrap().block_events.is_empty());
}

#[test]
fn unsafe_outbound_blocks_and_auto_recovers() {
    let probes = MockProbes::new();
    let events = TestEvents::default();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes.clone()),
        vec![utun_adapter()],
        events.clone(),
        test_config(),
    );

    let initial = watchdog.poll_once(4000.0, false);
    assert_eq!(initial.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert!(!watchdog.line_down_blocked());

    let unsafe_outbounds = ["SelectorGroup", "FallbackGroup", "DIRECT", "REJECT"];
    let mut timestamp = 4010.0_f64;
    for target in unsafe_outbounds {
        watchdog.update_settings(make_settings(target));
        probes.set_rules(vec![
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", target),
        ]);

        let prev_close = probes.close_all_calls();
        let blocked = watchdog.poll_once(timestamp, false);
        timestamp += 5.0;
        assert!(!blocked.outbound_safety.is_valid());
        assert!(watchdog.line_down_blocked());
        assert_eq!(probes.close_all_calls(), prev_close + 1);

        // 恢复合规 WireGuard 叶子 -> 自动解除。
        watchdog.update_settings(make_settings("US-Oregon-WG"));
        probes.set_rules(vec![
            rule("RULE-SET", "managed-apps-block", "REJECT"),
            rule("RULE-SET", "managed-apps", "US-Oregon-WG"),
        ]);
        let recovered = watchdog.poll_once(timestamp, false);
        timestamp += 5.0;
        assert_eq!(recovered.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
        assert!(!watchdog.line_down_blocked());
    }

    let log = events.log.lock().unwrap();
    assert_eq!(log.block_events.len(), unsafe_outbounds.len() * 2);
    assert_eq!(log.block_events.first().map(|e| e.0), Some(true));
    assert_eq!(log.block_events.last().map(|e| e.0), Some(false));
    assert!(
        log.alerts
            .iter()
            .any(|(t, _)| *t == rf_core::models::AlertType::OutboundFallback)
    );
}

#[test]
fn auto_heal_triggered_and_rate_limited() {
    let probes = MockProbes::new();
    probes.set_rules(vec![rule("MATCH", "", "DIRECT")]);
    let events = TestEvents::default();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes),
        vec![utun_adapter()],
        events.clone(),
        test_config(),
    );

    let t0 = 5000.0_f64;
    let h1 = watchdog.poll_once(t0, false);
    assert!(h1.is_vpn_active());
    assert!(!h1.rules_valid);
    assert_eq!(events.log.lock().unwrap().auto_heal_events.len(), 1);

    // 冷却期内不重复触发。
    let _ = watchdog.poll_once(t0 + 5.0, false);
    assert_eq!(events.log.lock().unwrap().auto_heal_events.len(), 1);

    // 冷却结束后允许再次触发。
    let _ = watchdog.poll_once(t0 + 16.0, false);
    assert_eq!(events.log.lock().unwrap().auto_heal_events.len(), 2);
}

#[test]
fn watchdog_consecutive_core_failure_threshold() {
    let probes = MockProbes::new();
    let events = TestEvents::default();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes.clone()),
        vec![utun_adapter()],
        events.clone(),
        test_config(),
    );

    let t0 = 5500.0_f64;
    let healthy = watchdog.poll_once(t0, false);
    assert!(healthy.core_reachable);
    assert_eq!(watchdog.consecutive_core_failures(), 0);

    probes.set_config_error(Some(ClashProbeError::Network("connection refused".to_string())));
    let fail1 = watchdog.poll_once(t0 + 0.5, false);
    assert!(!fail1.core_reachable);
    assert_eq!(watchdog.consecutive_core_failures(), 1);
    assert!(!events
        .log
        .lock()
        .unwrap()
        .alerts
        .iter()
        .any(|(t, _)| *t == rf_core::models::AlertType::CoreDown));

    let fail2 = watchdog.poll_once(t0 + 1.0, false);
    assert!(!fail2.core_reachable);
    assert_eq!(watchdog.consecutive_core_failures(), 2);
    assert!(events
        .log
        .lock()
        .unwrap()
        .alerts
        .iter()
        .any(|(t, _)| *t == rf_core::models::AlertType::CoreDown));

    probes.set_config_error(None);
    let recovered = watchdog.poll_once(t0 + 1.5, false);
    assert!(recovered.core_reachable);
    assert_eq!(watchdog.consecutive_core_failures(), 0);
}

#[test]
fn transient_proxies_error_does_not_false_trip_line_down() {
    let probes = MockProbes::new();
    let events = TestEvents::default();
    let watchdog = make_service(
        make_settings("US-Oregon-WG"),
        Some(probes.clone()),
        vec![utun_adapter()],
        events.clone(),
        test_config(),
    );

    let t0 = 7000.0_f64;
    let initial = watchdog.poll_once(t0, false);
    assert_eq!(initial.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert!(!watchdog.line_down_blocked());

    // 单次 /proxies 失败保留上次合规状态，不关闭连接。
    probes.set_proxies_error(Some(ClashProbeError::Timeout));
    let after1 = watchdog.poll_once(t0 + 0.5, false);
    assert_eq!(after1.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert!(!watchdog.line_down_blocked());
    assert_eq!(probes.close_all_calls(), 0);

    // 重载窗口内即使持续 /proxies 失败也不新触发阻断。
    watchdog.begin_config_reload(t0 + 1.0);
    let during = watchdog.poll_once(t0 + 1.5, false);
    assert_eq!(during.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert!(!watchdog.line_down_blocked());
    watchdog.end_config_reload(t0 + 2.0);

    // 冷却结束、且连续两次 /proxies 失败后，降级为 Missing 并阻断。
    let after_cooldown = watchdog.poll_once(t0 + 9.0, false);
    assert!(!after_cooldown.outbound_safety.is_valid());
    assert!(watchdog.line_down_blocked());
    assert_eq!(probes.close_all_calls(), 1);

    // 恢复。
    probes.set_proxies_error(None);
    let recovered = watchdog.poll_once(t0 + 9.5, false);
    assert_eq!(recovered.outbound_safety, OutboundSafetyStatus::ValidProxyLeaf);
    assert!(!watchdog.line_down_blocked());
}
