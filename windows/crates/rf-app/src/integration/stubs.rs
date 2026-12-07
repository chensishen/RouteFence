//! 集成层的桩实现：后端尚未合并时让 `rf-app` 可以独立编译与测试。
//!
//! 每个方法都返回 [`IntegrationError::NotIntegrated`]，不做任何实际工作。
//! 合并后端时把本文件的类型替换为真实实现（或在 [`backends`] 中接入）。

use std::collections::BTreeMap;

use rf_core::models::{
    AccessMode, AlertRecord, AppSettings, ClashConfig, ClashDiscoveryResult, ClashProxyInfo,
    EgressProbeResult, HostStat, ManagedApp, StatsRange, TrafficBucket, TrafficDailyBucket,
    TrafficSummary,
};

use super::{
    Backends, BypassScanResult, ClashConnectionInfo, ClashGateway, GuardianConfig,
    GuardianGateway, GuardianInstallState, GuardianStatus, IntegrationError, PatchRequest,
    ProbeGateway, RuleProviderInfo, Store, TrafficSnapshot, Watchdog, WatchdogContext,
    WatchdogEvent,
};

/// 生成"功能尚未接入"错误。
fn not_integrated(capability: &'static str) -> IntegrationError {
    // TODO(integration): 接入真实后端后删除本函数的全部调用点。
    IntegrationError::NotIntegrated(capability)
}

pub struct StubClash;

impl ClashGateway for StubClash {
    fn discover_all(&mut self) -> Vec<ClashDiscoveryResult> {
        // TODO(integration): rf_core::clash::config_discovery
        Vec::new()
    }

    fn discover(&mut self, _preferred_mode: Option<AccessMode>) -> Option<ClashDiscoveryResult> {
        // TODO(integration): rf_core::clash::config_discovery
        None
    }

    fn discover_candidates(&mut self, _mode: AccessMode) -> Vec<ClashDiscoveryResult> {
        // TODO(integration): rf_core::clash::config_discovery
        Vec::new()
    }

    fn read_secret(&mut self, _mode: AccessMode) -> String {
        // TODO(integration): rf_core::clash::config_discovery
        String::new()
    }

    fn probe(
        &mut self,
        _candidate: &ClashDiscoveryResult,
        _secret: &str,
    ) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError> {
        Err(not_integrated("Clash 控制口探测"))
    }

    fn fetch_proxies(&mut self) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError> {
        Err(not_integrated("读取 Clash 出站列表"))
    }

    fn fetch_config(&mut self) -> Result<ClashConfig, IntegrationError> {
        Err(not_integrated("读取 Clash 运行配置"))
    }

    fn fetch_rule_providers(&mut self) -> Result<Vec<RuleProviderInfo>, IntegrationError> {
        Err(not_integrated("读取 Clash 规则集状态"))
    }

    fn update_rule_provider(&mut self, _name: &str) -> Result<(), IntegrationError> {
        Err(not_integrated("Clash 规则集热更新"))
    }

    fn fetch_connections(&mut self) -> Result<Vec<ClashConnectionInfo>, IntegrationError> {
        Err(not_integrated("读取 Clash 连接"))
    }

    fn close_connection(&mut self, _id: &str) -> Result<(), IntegrationError> {
        Err(not_integrated("关闭 Clash 连接"))
    }

    fn apply_and_reload(&mut self, _request: &PatchRequest) -> Result<bool, IntegrationError> {
        Err(not_integrated("修补 Clash 配置"))
    }

    fn patch_files_on_disk(&mut self, _request: &PatchRequest) -> Result<(), IntegrationError> {
        Err(not_integrated("写入 Clash 规则集文件"))
    }

    fn override_snippet(&mut self, _settings: &AppSettings, _rule_sets: &rf_core::rules::rule_generator::GeneratedRuleSets) -> Result<String, IntegrationError> {
        Err(not_integrated("生成覆写片段"))
    }
}

pub struct StubGuardian;

impl GuardianGateway for StubGuardian {
    fn install_state(&mut self) -> GuardianInstallState {
        // TODO(integration): rf_core::guardian::installer
        GuardianInstallState::NotInstalled
    }

    fn is_running(&mut self) -> bool {
        // TODO(integration): rf_core::guardian::installer
        false
    }

    fn install(&mut self) -> Result<(), IntegrationError> {
        Err(not_integrated("安装围栏守护服务"))
    }

    fn revoke(&mut self) -> Result<(), IntegrationError> {
        Err(not_integrated("撤销围栏守护服务"))
    }

    fn start(&mut self) -> Result<(), IntegrationError> {
        Err(not_integrated("启动围栏守护进程"))
    }

    fn status(&mut self) -> Result<GuardianStatus, IntegrationError> {
        Err(not_integrated("读取守护进程状态"))
    }

    fn sync_config(&mut self, _config: &GuardianConfig) -> Result<GuardianStatus, IntegrationError> {
        Err(not_integrated("下发守护进程配置"))
    }

    fn flush_dns(&mut self) -> Result<GuardianStatus, IntegrationError> {
        Err(not_integrated("刷新系统 DNS"))
    }
}

pub struct StubWatchdog;

impl Watchdog for StubWatchdog {
    fn configure(&mut self, _context: &WatchdogContext, _armed: bool) {
        // TODO(integration): rf_core::watchdog::service
    }

    fn set_expected_rule_counts(&mut self, _managed: usize, _block: usize) {
        // TODO(integration): rf_core::watchdog::service
    }

    fn set_config_reloading(&mut self, _reloading: bool) {
        // TODO(integration): rf_core::watchdog::service
    }

    fn poll(&mut self) -> Vec<WatchdogEvent> {
        // TODO(integration): rf_core::watchdog::service
        Vec::new()
    }
}

pub struct StubProbe;

impl ProbeGateway for StubProbe {
    fn run_egress_probe(
        &mut self,
        _expected_ip: &str,
    ) -> Result<EgressProbeResult, IntegrationError> {
        Err(not_integrated("出口 IP 探针"))
    }

    fn run_bypass_scan(
        &mut self,
        _apps: &[ManagedApp],
        _clash_api_url: &str,
    ) -> Result<BypassScanResult, IntegrationError> {
        Err(not_integrated("旁路直连巡检"))
    }

    fn poll_bypass_scan(&mut self) -> Vec<BypassScanResult> {
        // TODO(integration): rf_core::verification::bypass_inspector
        Vec::new()
    }
}

pub struct StubStore;

impl Store for StubStore {
    fn load_settings(&mut self) -> Result<AppSettings, IntegrationError> {
        Ok(AppSettings::default())
    }

    fn save_settings(&mut self, _settings: &AppSettings) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn load_apps(&mut self) -> Result<Vec<ManagedApp>, IntegrationError> {
        Ok(Vec::new())
    }

    fn upsert_app(&mut self, _app: &ManagedApp) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn set_app_enabled(&mut self, _app_id: &str, _enabled: bool) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn update_extra_paths(
        &mut self,
        _app_id: &str,
        _paths: &[String],
    ) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn delete_app(&mut self, _app_id: &str) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn insert_alert(&mut self, alert: &AlertRecord) -> Result<AlertRecord, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(alert.clone())
    }

    fn recent_alerts(&mut self, _limit: usize) -> Result<Vec<AlertRecord>, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(Vec::new())
    }

    fn clear_alerts(&mut self) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn poll_traffic(&mut self) -> Result<TrafficSnapshot, IntegrationError> {
        // TODO(integration): rf_core::traffic::collector
        Ok(TrafficSnapshot::default())
    }

    fn traffic_summary(
        &mut self,
        _app_id: Option<&str>,
        _range: StatsRange,
        _now: i64,
    ) -> Result<TrafficSummary, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(TrafficSummary::default())
    }

    fn hourly_buckets(
        &mut self,
        _app_id: Option<&str>,
        _since: i64,
        _until: i64,
    ) -> Result<Vec<TrafficBucket>, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(Vec::new())
    }

    fn daily_buckets(
        &mut self,
        _app_id: Option<&str>,
        _range: StatsRange,
        _now: i64,
    ) -> Result<Vec<TrafficDailyBucket>, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(Vec::new())
    }

    fn top_hosts(
        &mut self,
        _app_id: &str,
        _range: StatsRange,
        _limit: usize,
        _now: i64,
    ) -> Result<Vec<HostStat>, IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(Vec::new())
    }

    fn clear_traffic_stats(&mut self) -> Result<(), IntegrationError> {
        // TODO(integration): rf_core::storage::database
        Ok(())
    }

    fn load_manual_secret(&mut self) -> Result<Option<String>, IntegrationError> {
        Ok(None)
    }

    fn save_manual_secret(&mut self, _secret: &str) -> Result<(), IntegrationError> {
        Ok(())
    }

    fn delete_manual_secret(&mut self) -> Result<(), IntegrationError> {
        Ok(())
    }
}

/// 返回一组桩后端。
pub fn backends() -> Backends {
    // TODO(integration): 替换为 rf-core 与守护进程的真实实现。
    Backends {
        clash: Box::new(StubClash),
        guardian: Box::new(StubGuardian),
        watchdog: Box::new(StubWatchdog),
        probe: Box::new(StubProbe),
        store: Box::new(StubStore),
    }
}
