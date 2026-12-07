//! 真实后端：把 [`super`] 中的五个集成 trait 委托给 `rf-core` / `rf-proto` 的真实实现。
//!
//! 每个 trait 的接法概述（详细见各类型上的文档）：
//! - [`RealClash`]：`ClashConfigDiscovery` + `ClashAPIClient` + `FlClash`/`Verge` 修补器 +
//!   `rule_validator` / `override_snippet_generator`。
//! - [`RealStore`]：`DatabaseManager`（SQLite）+ `SecretStore` + `TrafficCollector`。
//! - [`RealWatchdog`]：包装 `WatchdogService`，通过 [`EventSink`] 把其回调转成 [`WatchdogEvent`]。
//! - [`RealProbe`]：`EgressProbeRunner` + `BypassInspector`（后者仅 Windows 可用）。
//! - [`RealGuardian`]：安装/生命周期委托 [`super::guardian_installer`]，状态/同步委托
//!   [`super::guardian_ipc`]（仅在 Windows 可用；非 Windows 返回明确的 `Backend` 错误）。
//!
//! 多个后端共享一份 [`ClashState`]（当前发现到的 Clash 端点与客户端），使看门狗、流量采集与
//! Clash 网关看到同一个控制接口。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rf_core::clash::api_client::ClashAPIClient;
use rf_core::clash::config_discovery::{
    default_clash_verge_directory, default_fl_clash_directory, ClashConfigDiscovery, ControllerEndpoint,
};
use rf_core::clash::flclash_patcher::{write_atomic, FlClashConfigPatcher};
use rf_core::clash::rule_validator::{validate_outbound_safety as core_validate_outbound_safety, validate_rule_order as core_validate_rule_order};
use rf_core::clash::verge_patcher::ClashVergeConfigPatcher;
use rf_core::environment::app_bundle_environment::AppBundleEnvironment;
use rf_core::models::{
    AccessMode, AlertRecord, AppSettings, ClashAPIError, ClashConfig, ClashConnectionsSnapshot,
    ClashDiscoveryResult, ClashProxyInfo, ClashRule, ClashRuleProvidersResponse, ClashRulesResponse, EgressProbeResult,
    HealthStatus, HostStat, ManagedApp, OutboundSafetyStatus, RuleOrderValidation, StatsRange,
    TrafficBucket, TrafficDailyBucket, TrafficSummary,
};
use rf_core::rules::rule_generator::GeneratedRuleSets;
use rf_core::storage::database::DatabaseManager;
use rf_core::storage::secret_store::{SecretStore, SecretStoreError, DEFAULT_ACCOUNT, DEFAULT_SERVICE};
use rf_core::traffic::collector::{ConnectionsProvider, TrafficCollector};
use rf_core::verification::bypass_inspector::BypassInspector;
use rf_core::verification::egress_probe_runner::EgressProbeRunner;
use rf_core::verification::tun_inspector::{NetworkAdapter, SystemTunProbe, TunProbe, TunProbeError};
use rf_core::watchdog::core_process_monitor::{
    CoreProcessSource, CoreProcessSourceError, SystemCoreProcessSource,
};
use rf_core::watchdog::service::{
    ClashProbeError, ClashProbes, LiveVPNStatus as CoreLiveVPNStatus, RuleValidation as CoreRuleValidation,
    WatchdogConfig as CoreWatchdogConfig, WatchdogEvents, WatchdogService,
};
use rf_proto::{GuardianConfig, GuardianStatus};

use super::{
    Backends, BypassFinding, BypassScanResult, ClashConnectionInfo, ClashGateway, GuardianGateway,
    GuardianInstallState, IntegrationError, LiveVPNStatus, PatchRequest, ProbeGateway,
    RuleProviderInfo, Store, TrafficSnapshot, Watchdog, WatchdogContext, WatchdogEvent,
};

// ---------------------------------------------------------------------------
// 共享的 Clash 连接状态
// ---------------------------------------------------------------------------

/// 共享的 Clash 连接状态：当前接入模式、发现到的端点、当前可用的客户端，以及默认数据目录。
pub struct ClashState {
    pub mode: AccessMode,
    pub endpoint: Option<ControllerEndpoint>,
    pub client: Option<ClashAPIClient>,
    pub fl_clash_directory: PathBuf,
    pub verge_directory: PathBuf,
}

impl Default for ClashState {
    fn default() -> Self {
        Self {
            mode: AccessMode::FlClashController,
            endpoint: None,
            client: None,
            fl_clash_directory: default_fl_clash_directory(),
            verge_directory: default_clash_verge_directory(),
        }
    }
}

/// 共享状态句柄。
pub type SharedClash = Arc<Mutex<ClashState>>;

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

fn now_secs_f64() -> f64 {
    now_secs() as f64
}

fn backend_error(error: impl std::fmt::Display) -> IntegrationError {
    IntegrationError::Backend(error.to_string())
}

/// 构造一组真实后端，供 `main.rs` 使用。
pub fn real_backends() -> Backends {
    let database = Arc::new(open_database());
    let shared: SharedClash = Arc::new(Mutex::new(ClashState::default()));

    Backends {
        clash: Box::new(RealClash::new(shared.clone())),
        guardian: Box::new(RealGuardian::new()),
        watchdog: Box::new(RealWatchdog::new(AppSettings::default(), Some(std::sync::Arc::new(
            ProbesAdapter { shared: shared.clone() },
        )))),
        probe: Box::new(RealProbe::new(database.clone())),
        store: Box::new(RealStore::new(database, shared)),
    }
}

/// 打开本机数据库；失败时退回内存数据库，保证界面仍能启动。
fn open_database() -> DatabaseManager {
    let path = default_database_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    DatabaseManager::open(&path).unwrap_or_else(|error| {
        eprintln!("打开数据库失败（{}）：{error}；改用内存数据库", path.display());
        DatabaseManager::in_memory().expect("创建内存数据库失败")
    })
}

fn default_database_path() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join("RouteFence").join("routeguard.sqlite")
    }
    #[cfg(not(windows))]
    {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        base.join(".routefence").join("routeguard.sqlite")
    }
}

// ---------------------------------------------------------------------------
// ClashGateway
// ---------------------------------------------------------------------------

/// 真实 Clash 网关。
pub struct RealClash {
    shared: SharedClash,
}

impl RealClash {
    pub fn new(shared: SharedClash) -> Self {
        Self { shared }
    }

    /// 用既有客户端与目录构造（测试注入 `RecordingTransport` 时使用）。
    pub fn with_client(
        client: ClashAPIClient,
        mode: AccessMode,
        fl_clash_directory: impl Into<PathBuf>,
        verge_directory: impl Into<PathBuf>,
    ) -> Self {
        let state = ClashState {
            mode,
            endpoint: None,
            client: Some(client),
            fl_clash_directory: fl_clash_directory.into(),
            verge_directory: verge_directory.into(),
        };
        Self {
            shared: Arc::new(Mutex::new(state)),
        }
    }

    fn discovery(&self) -> ClashConfigDiscovery {
        let state = self.shared.lock().expect("Clash 状态锁");
        ClashConfigDiscovery::new(
            state.fl_clash_directory.clone(),
            state.verge_directory.clone(),
            None,
        )
    }

    fn adopt(&self, endpoint: &ControllerEndpoint) {
        let mut state = self.shared.lock().expect("Clash 状态锁");
        state.mode = endpoint.result.access_mode;
        state.client = endpoint.make_client(ClashAPIClient::DEFAULT_TIMEOUT).ok();
        state.endpoint = Some(endpoint.clone());
    }

    fn client(&self) -> Result<ClashAPIClient, IntegrationError> {
        self.shared
            .lock()
            .expect("Clash 状态锁")
            .client
            .clone()
            .ok_or_else(|| IntegrationError::Backend(String::from("尚未连接 Clash 控制接口，请先自动探测或保存地址")))
    }
}

impl ClashGateway for RealClash {
    fn discover_all(&mut self) -> Vec<ClashDiscoveryResult> {
        let endpoints = self.discovery().discover_all();
        if let Some(first) = endpoints.first() {
            self.adopt(first);
        }
        endpoints.into_iter().map(|endpoint| endpoint.result).collect()
    }

    fn discover(&mut self, preferred_mode: Option<AccessMode>) -> Option<ClashDiscoveryResult> {
        let endpoint = self.discovery().discover(preferred_mode, &[])?;
        self.adopt(&endpoint);
        Some(endpoint.result)
    }

    fn discover_candidates(&mut self, mode: AccessMode) -> Vec<ClashDiscoveryResult> {
        self.discovery()
            .discover_candidates(mode)
            .into_iter()
            .map(|endpoint| endpoint.result)
            .collect()
    }

    fn read_secret(&mut self, mode: AccessMode) -> String {
        self.discovery().read_secret(mode)
    }

    fn probe(
        &mut self,
        candidate: &ClashDiscoveryResult,
        secret: &str,
    ) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError> {
        let client = ClashAPIClient::from_url(&candidate.api_url, secret, ClashAPIClient::DEFAULT_TIMEOUT)
            .map_err(backend_error)?;
        let proxies = client.get_proxies().map_err(backend_error)?.proxies;
        let mut state = self.shared.lock().expect("Clash 状态锁");
        state.mode = candidate.access_mode;
        state.client = Some(client);
        Ok(proxies)
    }

    fn fetch_proxies(&mut self) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError> {
        let client = self.client()?;
        let mut proxies = client.get_proxies().map_err(backend_error)?.proxies;
        if let Ok(providers) = client.get_proxy_providers() {
            for provider in providers.providers.into_values() {
                for proxy in provider.proxies.unwrap_or_default() {
                    proxies.entry(proxy.name.clone()).or_insert(proxy);
                }
            }
        }
        Ok(proxies)
    }

    fn fetch_config(&mut self) -> Result<ClashConfig, IntegrationError> {
        self.client()?.get_config().map_err(backend_error)
    }

    fn fetch_rule_providers(&mut self) -> Result<Vec<RuleProviderInfo>, IntegrationError> {
        let providers = self.client()?.get_rule_providers().map_err(backend_error)?.providers;
        Ok(providers
            .into_iter()
            .map(|(name, provider)| RuleProviderInfo {
                name,
                rule_count: provider.rule_count,
            })
            .collect())
    }

    fn update_rule_provider(&mut self, name: &str) -> Result<(), IntegrationError> {
        self.client()?.update_rule_provider(name).map_err(backend_error)
    }

    fn fetch_connections(&mut self) -> Result<Vec<ClashConnectionInfo>, IntegrationError> {
        let snapshot = self.client()?.get_connections().map_err(backend_error)?;
        Ok(snapshot
            .connections
            .unwrap_or_default()
            .into_iter()
            .map(|connection| ClashConnectionInfo {
                id: connection.id,
                process_path: connection.metadata.process_path.unwrap_or_default(),
                process_name: connection.metadata.process.unwrap_or_default(),
            })
            .collect())
    }

    fn close_connection(&mut self, id: &str) -> Result<(), IntegrationError> {
        self.client()?.close_connection(id).map_err(backend_error)
    }

    fn apply_and_reload(&mut self, request: &PatchRequest) -> Result<bool, IntegrationError> {
        let client = self.client()?;
        let (mode, fl_dir, verge_dir, active_profile) = {
            let state = self.shared.lock().expect("Clash 状态锁");
            (
                state.mode,
                state.fl_clash_directory.clone(),
                state.verge_directory.clone(),
                state
                    .endpoint
                    .as_ref()
                    .and_then(|endpoint| endpoint.result.active_profile_path.clone()),
            )
        };
        match mode {
            AccessMode::FlClashController => {
                let patcher = FlClashConfigPatcher::new(fl_dir);
                let (hashed_managed, hashed_block) = patcher.discover_hashed_provider_paths();
                let active = active_profile.as_deref().map(Path::new);
                let result = patcher
                    .apply_and_reload(
                        &request.rule_sets,
                        &request.outbound,
                        request.allow_lan,
                        active,
                        &hashed_managed,
                        &hashed_block,
                        &client,
                    )
                    .map_err(backend_error)?;
                Ok(result.rule_validation.map(|validation| validation.is_valid).unwrap_or(true))
            }
            AccessMode::VergeController => {
                let patcher = ClashVergeConfigPatcher::new(verge_dir);
                let result = patcher
                    .apply_and_reload(&request.rule_sets, &request.outbound, request.allow_lan, None, &client)
                    .map_err(backend_error)?;
                Ok(result.rule_validation.is_valid)
            }
            AccessMode::StandaloneCore => Err(IntegrationError::Backend(String::from(
                "独立 Mihomo 内核模式尚未实现",
            ))),
        }
    }

    fn patch_files_on_disk(&mut self, request: &PatchRequest) -> Result<(), IntegrationError> {
        let (mode, fl_dir, verge_dir) = {
            let state = self.shared.lock().expect("Clash 状态锁");
            (state.mode, state.fl_clash_directory.clone(), state.verge_directory.clone())
        };
        match mode {
            AccessMode::FlClashController => {
                let patcher = FlClashConfigPatcher::new(fl_dir);
                patcher
                    .sync_rule_files(&request.rule_sets, &[], &[], false)
                    .map(|_| ())
                    .map_err(backend_error)
            }
            AccessMode::VergeController => {
                write_verge_files(&ClashVergeConfigPatcher::new(verge_dir), request)
            }
            AccessMode::StandaloneCore => Err(IntegrationError::Backend(String::from(
                "独立 Mihomo 内核模式尚未实现",
            ))),
        }
    }

    fn override_snippet(&mut self, settings: &AppSettings, rule_sets: &GeneratedRuleSets) -> Result<String, IntegrationError> {
        Ok(rf_core::rules::override_snippet_generator::generate_snippet(settings, Some(rule_sets)))
    }
}

/// 仅把 Clash Verge Rev 的四个文件写盘（不热重载），用于 Clash 离线时。
fn write_verge_files(
    patcher: &ClashVergeConfigPatcher,
    request: &PatchRequest,
) -> Result<(), IntegrationError> {
    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();

    let merge_path = patcher.merge_yaml_path();
    let merged = patcher.patch_merge_yaml(&read(&merge_path), &request.rule_sets);
    write_atomic(&merged, &merge_path, false).map_err(backend_error)?;

    let script_path = patcher.script_js_path();
    let script = patcher
        .patch_script_js(&read(&script_path), &request.rule_sets, &request.outbound, request.allow_lan)
        .map_err(backend_error)?;
    write_atomic(&script, &script_path, false).map_err(backend_error)?;

    let dns_path = patcher.dns_config_path();
    let dns = patcher.patch_dns_config_yaml(&read(&dns_path));
    write_atomic(&dns, &dns_path, false).map_err(backend_error)?;

    let runtime_path = patcher.runtime_config_path();
    let runtime = patcher
        .patch_runtime_config_yaml(&read(&runtime_path), &request.rule_sets, &request.outbound, request.allow_lan, None)
        .map_err(backend_error)?;
    write_atomic(&runtime, &runtime_path, false).map_err(backend_error)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// 把当前共享 Clash 客户端包装成流量采集的连接来源。
struct ClientConnectionsProvider {
    client: ClashAPIClient,
}

impl ConnectionsProvider for ClientConnectionsProvider {
    fn get_connections(&self) -> Result<ClashConnectionsSnapshot, String> {
        self.client.get_connections().map_err(|error| error.to_string())
    }
}

/// 基于 SQLite 的真实本地存储与流量采集。
pub struct RealStore {
    database: Arc<DatabaseManager>,
    secrets: SecretStore,
    collector: TrafficCollector,
    apps: Vec<ManagedApp>,
    settings: AppSettings,
    shared: SharedClash,
}

impl RealStore {
    pub fn new(database: Arc<DatabaseManager>, shared: SharedClash) -> Self {
        Self {
            collector: TrafficCollector::with_database(database.clone()),
            database,
            secrets: SecretStore::new(DEFAULT_SERVICE),
            apps: Vec::new(),
            settings: AppSettings::default(),
            shared,
        }
    }

    /// 用独立数据库构造（仅作流量/设置缓存，不含共享 Clash 状态），供测试使用。
    ///
    /// 凭据库使用独立的服务名，避免在真实 Windows 上读写用户实际的 Clash Secret。
    pub fn for_tests(database: Arc<DatabaseManager>) -> Self {
        let mut store = Self::new(database, Arc::new(Mutex::new(ClashState::default())));
        store.secrets = SecretStore::new("com.routeguard.app.clash-secret.test");
        store
    }

    fn cache_app(&mut self, app: &ManagedApp) {
        if let Some(existing) = self.apps.iter_mut().find(|candidate| candidate.id == app.id) {
            *existing = app.clone();
        } else {
            self.apps.push(app.clone());
        }
    }
}

impl Store for RealStore {
    fn load_settings(&mut self) -> Result<AppSettings, IntegrationError> {
        let settings = self.database.load_settings().map_err(backend_error)?;
        self.settings = settings.clone();
        Ok(settings)
    }

    fn save_settings(&mut self, settings: &AppSettings) -> Result<(), IntegrationError> {
        self.database.save_settings(settings).map_err(backend_error)?;
        self.settings = settings.clone();
        Ok(())
    }

    fn load_apps(&mut self) -> Result<Vec<ManagedApp>, IntegrationError> {
        let apps = self.database.fetch_apps().map_err(backend_error)?;
        self.apps = apps.clone();
        Ok(apps)
    }

    fn upsert_app(&mut self, app: &ManagedApp) -> Result<(), IntegrationError> {
        self.database.upsert_app(app).map_err(backend_error)?;
        self.cache_app(app);
        Ok(())
    }

    fn set_app_enabled(&mut self, app_id: &str, enabled: bool) -> Result<(), IntegrationError> {
        self.database.set_app_enabled(app_id, enabled).map_err(backend_error)?;
        if let Some(app) = self.apps.iter_mut().find(|candidate| candidate.id == app_id) {
            app.enabled = enabled;
        }
        Ok(())
    }

    fn update_extra_paths(&mut self, app_id: &str, paths: &[String]) -> Result<(), IntegrationError> {
        self.database.update_extra_paths(app_id, paths).map_err(backend_error)?;
        if let Some(app) = self.apps.iter_mut().find(|candidate| candidate.id == app_id) {
            app.extra_paths = paths.to_vec();
        }
        Ok(())
    }

    fn delete_app(&mut self, app_id: &str) -> Result<(), IntegrationError> {
        self.database.delete_app(app_id).map_err(backend_error)?;
        self.apps.retain(|candidate| candidate.id != app_id);
        Ok(())
    }

    fn insert_alert(&mut self, alert: &AlertRecord) -> Result<AlertRecord, IntegrationError> {
        self.database.insert_alert(alert).map_err(backend_error)
    }

    fn recent_alerts(&mut self, limit: usize) -> Result<Vec<AlertRecord>, IntegrationError> {
        self.database.recent_alerts(limit, None).map_err(backend_error)
    }

    fn clear_alerts(&mut self) -> Result<(), IntegrationError> {
        self.database.clear_alerts().map_err(backend_error)
    }

    fn poll_traffic(&mut self) -> Result<TrafficSnapshot, IntegrationError> {
        let client = self.shared.lock().expect("Clash 状态锁").client.clone();
        let Some(client) = client else {
            return Ok(TrafficSnapshot::default());
        };
        let provider = ClientConnectionsProvider { client };
        let now = now_secs();
        match self
            .collector
            .poll_once(&provider, &self.apps, &self.settings, false, now)
        {
            Ok(result) => Ok(TrafficSnapshot {
                live_connections: result.live_connections,
                emitted_alerts: result.emitted_alerts,
                per_app_active_counts: result.per_app_active_counts,
                off_route_app_ids: result.off_route_app_ids.into_iter().collect(),
            }),
            Err(_) => Ok(TrafficSnapshot::default()),
        }
    }

    fn traffic_summary(
        &mut self,
        app_id: Option<&str>,
        range: StatsRange,
        now: i64,
    ) -> Result<TrafficSummary, IntegrationError> {
        self.database.traffic_summary(app_id, range, now).map_err(backend_error)
    }

    fn hourly_buckets(
        &mut self,
        app_id: Option<&str>,
        since: i64,
        until: i64,
    ) -> Result<Vec<TrafficBucket>, IntegrationError> {
        self.database.hourly_buckets(app_id, since, until).map_err(backend_error)
    }

    fn daily_buckets(
        &mut self,
        app_id: Option<&str>,
        range: StatsRange,
        now: i64,
    ) -> Result<Vec<TrafficDailyBucket>, IntegrationError> {
        self.database.daily_buckets(app_id, range, now).map_err(backend_error)
    }

    fn top_hosts(
        &mut self,
        app_id: &str,
        range: StatsRange,
        limit: usize,
        now: i64,
    ) -> Result<Vec<HostStat>, IntegrationError> {
        self.database
            .top_hosts(Some(app_id), range, limit, now)
            .map_err(backend_error)
    }

    fn clear_traffic_stats(&mut self) -> Result<(), IntegrationError> {
        self.database.clear_traffic_stats().map_err(backend_error)
    }

    fn load_manual_secret(&mut self) -> Result<Option<String>, IntegrationError> {
        match self.secrets.load_manual_secret(DEFAULT_ACCOUNT) {
            Ok(secret) => Ok(secret),
            // 非 Windows 平台凭据库不可用，视为未保存手动密钥。
            Err(SecretStoreError::Unsupported) => Ok(None),
            Err(error) => Err(backend_error(error)),
        }
    }

    fn save_manual_secret(&mut self, secret: &str) -> Result<(), IntegrationError> {
        let outcome = if secret.trim().is_empty() {
            self.secrets.delete_manual_secret(DEFAULT_ACCOUNT)
        } else {
            self.secrets.save_manual_secret(secret.trim(), DEFAULT_ACCOUNT)
        };
        match outcome {
            Ok(()) | Err(SecretStoreError::Unsupported) => Ok(()),
            Err(error) => Err(backend_error(error)),
        }
    }

    fn delete_manual_secret(&mut self) -> Result<(), IntegrationError> {
        match self.secrets.delete_manual_secret(DEFAULT_ACCOUNT) {
            Ok(()) | Err(SecretStoreError::Unsupported) => Ok(()),
            Err(error) => Err(backend_error(error)),
        }
    }
}

// ---------------------------------------------------------------------------
// Watchdog
// ---------------------------------------------------------------------------

/// 把 `WatchdogService` 的 [`ClashProbes`] 能力适配到共享客户端。
struct ProbesAdapter {
    shared: SharedClash,
}

impl ProbesAdapter {
    fn client(&self) -> Result<ClashAPIClient, ClashProbeError> {
        self.shared
            .lock()
            .expect("Clash 状态锁")
            .client
            .clone()
            .ok_or_else(|| ClashProbeError::Network(String::from("尚未连接 Clash 控制接口")))
    }
}

fn map_probe_error(error: ClashAPIError) -> ClashProbeError {
    match error {
        ClashAPIError::Timeout => ClashProbeError::Timeout,
        ClashAPIError::HttpError { status_code, body } => ClashProbeError::Http { status_code, body },
        ClashAPIError::DecodingError(message) => ClashProbeError::Decoding(message),
        ClashAPIError::NetworkError(message)
        | ClashAPIError::InvalidEndpoint(message)
        | ClashAPIError::NonLoopbackRejected(message) => ClashProbeError::Network(message),
    }
}

impl ClashProbes for ProbesAdapter {
    fn get_config(&self) -> Result<ClashConfig, ClashProbeError> {
        self.client()?.get_config().map_err(map_probe_error)
    }

    fn get_rules(&self) -> Result<ClashRulesResponse, ClashProbeError> {
        self.client()?.get_rules().map_err(map_probe_error)
    }

    fn get_rule_providers(&self) -> Result<ClashRuleProvidersResponse, ClashProbeError> {
        self.client()?.get_rule_providers().map_err(map_probe_error)
    }

    fn get_proxies(&self) -> Result<BTreeMap<String, ClashProxyInfo>, ClashProbeError> {
        self.client()?.get_proxies().map(|response| response.proxies).map_err(map_probe_error)
    }

    fn measure_proxy_delay(&self, name: &str, test_url: &str, timeout_ms: i64) -> Result<i64, ClashProbeError> {
        self.client()?
            .measure_proxy_delay(name, test_url, timeout_ms)
            .map_err(map_probe_error)
    }

    fn close_all_connections(&self) -> Result<(), ClashProbeError> {
        self.client()?.close_all_connections().map_err(map_probe_error)
    }
}

/// 把 `rule_validator` 的纯函数适配为看门狗的 [`CoreRuleValidation`]。
struct RuleValidationAdapter;

impl CoreRuleValidation for RuleValidationAdapter {
    fn validate_rule_order(
        &self,
        rules: &[ClashRule],
        block_provider_name: &str,
        managed_provider_name: &str,
        outbound_name: &str,
        allow_lan: bool,
    ) -> RuleOrderValidation {
        core_validate_rule_order(rules, block_provider_name, managed_provider_name, outbound_name, allow_lan)
    }

    fn validate_outbound_safety(
        &self,
        outbound_name: &str,
        proxies: &BTreeMap<String, ClashProxyInfo>,
    ) -> OutboundSafetyStatus {
        core_validate_outbound_safety(outbound_name, proxies)
    }
}

/// 非 Windows 或系统探测不可用时的空 TUN 探测器。
struct FallbackTunProbe;

impl TunProbe for FallbackTunProbe {
    fn adapters(&self) -> Result<Vec<NetworkAdapter>, TunProbeError> {
        Ok(Vec::new())
    }
}

/// 系统进程来源不可用时的空来源。
struct FallbackCoreProcessSource;

impl CoreProcessSource for FallbackCoreProcessSource {
    fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
        Ok(Vec::new())
    }
}

/// 把看门狗回调转成 [`WatchdogEvent`] 并放入共享队列。
struct EventSink {
    queue: Arc<Mutex<Vec<WatchdogEvent>>>,
}

impl EventSink {
    fn push(&self, event: WatchdogEvent) {
        self.queue.lock().expect("看门狗事件队列锁").push(event);
    }
}

fn map_live_status(live: &CoreLiveVPNStatus) -> LiveVPNStatus {
    LiveVPNStatus {
        consecutive_core_failures: live.consecutive_core_failures as u32,
        line_down_blocked: live.line_down_blocked,
        line_down_reason: live.line_down_reason.clone(),
        checked_at: live.checked_at,
    }
}

impl WatchdogEvents for EventSink {
    fn health_updated(&self, health: &HealthStatus, live: &CoreLiveVPNStatus) {
        self.push(WatchdogEvent::HealthUpdated(health.clone(), map_live_status(live)));
    }

    fn block_state_changed(&self, blocked: bool, reason: Option<&str>) {
        self.push(WatchdogEvent::BlockStateChanged {
            blocked,
            reason: reason.map(str::to_string),
        });
    }

    fn auto_heal_needed(&self, reasons: &[String]) {
        self.push(WatchdogEvent::AutoHealNeeded(reasons.to_vec()));
    }

    fn alert(&self, alert_type: rf_core::models::AlertType, detail: &str) {
        self.push(WatchdogEvent::Alert(alert_type, detail.to_string()));
    }

    fn proxies_updated(&self, proxies: &BTreeMap<String, ClashProxyInfo>) {
        self.push(WatchdogEvent::ProxiesUpdated(proxies.clone()));
    }

    fn running_client_switch_detected(&self, new_mode: AccessMode) {
        self.push(WatchdogEvent::RunningClientSwitchDetected(new_mode));
    }
}

/// 包装 [`WatchdogService`] 的真实看门狗。
pub struct RealWatchdog {
    service: Arc<WatchdogService>,
    probes: Arc<dyn ClashProbes>,
    queue: Arc<Mutex<Vec<WatchdogEvent>>>,
}

impl RealWatchdog {
    /// 用默认依赖构造；`probes` 为 `None` 时按内核失联处理。
    pub fn new(settings: AppSettings, probes: Option<Arc<dyn ClashProbes>>) -> Self {
        let probes = probes.unwrap_or_else(|| Arc::new(ProbesAdapter { shared: Arc::new(Mutex::new(ClashState::default())) }));
        let queue: Arc<Mutex<Vec<WatchdogEvent>>> = Arc::new(Mutex::new(Vec::new()));
        let events: Arc<dyn WatchdogEvents> = Arc::new(EventSink { queue: queue.clone() });

        let tun_probe: Arc<dyn TunProbe> = SystemTunProbe::new()
            .map(|probe| Arc::new(probe) as Arc<dyn TunProbe>)
            .unwrap_or_else(|_| Arc::new(FallbackTunProbe));
        let core_source: Arc<dyn CoreProcessSource> = SystemCoreProcessSource::new()
            .map(|source| Arc::new(source) as Arc<dyn CoreProcessSource>)
            .unwrap_or_else(|_| Arc::new(FallbackCoreProcessSource));

        let service = WatchdogService::new(
            settings,
            Some(probes.clone()),
            Arc::new(RuleValidationAdapter),
            tun_probe,
            core_source,
            events,
            CoreWatchdogConfig::default(),
        );
        Self {
            service: Arc::new(service),
            probes,
            queue,
        }
    }

    /// 供 `main.rs` 在切换客户端后读取底层服务（保留接口）。
    pub fn service(&self) -> Arc<WatchdogService> {
        self.service.clone()
    }
}

impl Watchdog for RealWatchdog {
    fn configure(&mut self, context: &WatchdogContext, armed: bool) {
        self.service.update_settings(context.settings.clone());
        self.service.update_client(Some(self.probes.clone()));
        if armed {
            self.service.arm();
        } else {
            self.service.disarm();
        }
    }

    fn set_expected_rule_counts(&mut self, managed: usize, block: usize) {
        self.service.update_expected_rule_counts(managed, block);
    }

    fn set_config_reloading(&mut self, reloading: bool) {
        let now = now_secs_f64();
        if reloading {
            self.service.begin_config_reload(now);
        } else {
            self.service.end_config_reload(now);
        }
    }

    fn poll(&mut self) -> Vec<WatchdogEvent> {
        self.service.poll_once(now_secs_f64(), false);
        let mut queue = self.queue.lock().expect("看门狗事件队列锁");
        std::mem::take(&mut *queue)
    }
}

// ---------------------------------------------------------------------------
// ProbeGateway
// ---------------------------------------------------------------------------

/// 真实出口探针与旁路巡检。
pub struct RealProbe {
    egress: EgressProbeRunner,
    database: Arc<DatabaseManager>,
    bypass: Option<BypassInspector>,
}

impl RealProbe {
    pub fn new(database: Arc<DatabaseManager>) -> Self {
        Self {
            egress: EgressProbeRunner::new(None, AppBundleEnvironment::from_current_exe()),
            database,
            // `BypassInspector::system()` 仅在 Windows 可用；其他平台返回 Unsupported。
            bypass: BypassInspector::system().ok(),
        }
    }

    /// 用以注入执行器的出口探针构造（测试用）。
    pub fn with_egress(database: Arc<DatabaseManager>, egress: EgressProbeRunner) -> Self {
        Self {
            egress,
            database,
            bypass: None,
        }
    }
}

impl ProbeGateway for RealProbe {
    fn run_egress_probe(&mut self, expected_ip: &str) -> Result<EgressProbeResult, IntegrationError> {
        Ok(self
            .egress
            .run_probe(expected_ip, None, 5.0, Some(&self.database), now_secs()))
    }

    fn run_bypass_scan(
        &mut self,
        apps: &[ManagedApp],
        clash_api_url: &str,
    ) -> Result<BypassScanResult, IntegrationError> {
        let Some(inspector) = self.bypass.as_mut() else {
            return Err(IntegrationError::Backend(String::from(
                "旁路巡检仅支持 Windows，且需要系统连接枚举能力",
            )));
        };
        let tun_addresses: Vec<String> = Vec::new();
        let result = inspector.scan(apps, &tun_addresses, clash_api_url, Some(&self.database), now_secs());
        Ok(BypassScanResult {
            findings: result
                .findings
                .into_iter()
                .map(|finding| BypassFinding {
                    app_id: finding.app_id,
                    app_name: finding.app_name,
                    pid: finding.pid,
                    process_name: finding.process_name,
                    local_address: finding.local_address,
                    remote_address: finding.remote_address,
                    protocol_name: finding.protocol_name,
                    detected_at: finding.detected_at,
                })
                .collect(),
            emitted_alerts: result.emitted_alerts,
            scanned_at: result.scanned_at,
        })
    }

    fn poll_bypass_scan(&mut self) -> Vec<BypassScanResult> {
        Vec::new()
    }
}

// ---------------------------------------------------------------------------
// GuardianGateway
// ---------------------------------------------------------------------------

/// 真实守护服务网关。
///
/// 决策引擎在 `rf_core::guardian::decision_engine`（单一事实来源）；IPC 客户端与安装器因需要
/// `rf-proto` 类型（`rf-proto` 依赖 `rf-core`，反向会成环）而放在本集成层：
/// [`super::guardian_ipc`] 与 [`super::guardian_installer`]。非 Windows 平台上 `guard` 功能不可用，
/// 返回明确的 `Backend` 错误。
pub struct RealGuardian {
    #[cfg(windows)]
    installer: super::guardian_installer::GuardianInstaller<
        super::guardian_installer::WindowsServiceControl,
        super::guardian_installer::WindowsFileProbe,
        super::guardian_installer::WindowsElevatedRunner,
    >,
    #[cfg(windows)]
    ipc: super::guardian_ipc::GuardianIpcClient<super::guardian_ipc::WindowsPipeExchange>,
}

impl RealGuardian {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            Self {
                installer: super::guardian_installer::system_installer(),
                ipc: super::guardian_ipc::GuardianIpcClient::new(
                    super::guardian_ipc::WindowsPipeExchange,
                )
                .with_expected_version(rf_core::models::paths::DAEMON_BINARY_VERSION),
            }
        }
        #[cfg(not(windows))]
        {
            Self {}
        }
    }
}

impl Default for RealGuardian {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
fn map_install_state(state: super::guardian_installer::InstallationState) -> GuardianInstallState {
    use super::guardian_installer::InstallationState;
    match state {
        InstallationState::NotInstalled => GuardianInstallState::NotInstalled,
        InstallationState::InstalledUpToDate => GuardianInstallState::InstalledUpToDate,
        InstallationState::UpdateRequired => GuardianInstallState::UpdateRequired,
        InstallationState::BundledHelperMissing => GuardianInstallState::BundledHelperMissing,
    }
}

#[cfg(windows)]
fn guardian_ipc_error(error: super::guardian_ipc::GuardianIpcError) -> IntegrationError {
    IntegrationError::Backend(error.to_string())
}

#[cfg(windows)]
impl GuardianGateway for RealGuardian {
    fn install_state(&mut self) -> GuardianInstallState {
        map_install_state(self.installer.installation_state())
    }

    fn is_running(&mut self) -> bool {
        self.installer.is_running()
    }

    fn install(&mut self) -> Result<(), IntegrationError> {
        self.installer.install().map_err(IntegrationError::Backend)
    }

    fn revoke(&mut self) -> Result<(), IntegrationError> {
        self.installer.revoke().map_err(IntegrationError::Backend)
    }

    fn start(&mut self) -> Result<(), IntegrationError> {
        self.installer.start().map_err(IntegrationError::Backend)
    }

    fn status(&mut self) -> Result<GuardianStatus, IntegrationError> {
        self.ipc.status().map_err(guardian_ipc_error)
    }

    fn sync_config(&mut self, config: &GuardianConfig) -> Result<GuardianStatus, IntegrationError> {
        self.ipc.sync_config(config).map_err(guardian_ipc_error)
    }

    fn flush_dns(&mut self) -> Result<GuardianStatus, IntegrationError> {
        self.ipc.flush_dns().map_err(guardian_ipc_error)
    }
}

#[cfg(not(windows))]
fn guardian_windows_only() -> IntegrationError {
    IntegrationError::Backend(String::from("守护服务仅 Windows 支持"))
}

#[cfg(not(windows))]
impl GuardianGateway for RealGuardian {
    fn install_state(&mut self) -> GuardianInstallState {
        GuardianInstallState::NotInstalled
    }

    fn is_running(&mut self) -> bool {
        false
    }

    fn install(&mut self) -> Result<(), IntegrationError> {
        Err(guardian_windows_only())
    }

    fn revoke(&mut self) -> Result<(), IntegrationError> {
        Err(guardian_windows_only())
    }

    fn start(&mut self) -> Result<(), IntegrationError> {
        Err(guardian_windows_only())
    }

    fn status(&mut self) -> Result<GuardianStatus, IntegrationError> {
        Err(guardian_windows_only())
    }

    fn sync_config(&mut self, _config: &GuardianConfig) -> Result<GuardianStatus, IntegrationError> {
        Err(guardian_windows_only())
    }

    fn flush_dns(&mut self) -> Result<GuardianStatus, IntegrationError> {
        Err(guardian_windows_only())
    }
}
