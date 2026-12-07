//! 集成层：界面与 `rf-core` / 守护进程之间的唯一边界。
//!
//! 状态编排与界面代码只依赖这里定义的 trait，不直接调用 `rf-core` 的后端模块或守护进程。
//! 真实后端实现在 [`backends`] 中（委托给 `rf-core` / `rf-proto`）；[`stubs`] 仅保留给界面
//! 单元测试构造空后端使用，生产入口 `main.rs` 使用 [`real_backends`]。

use std::collections::BTreeMap;

use rf_core::models::{
    AccessMode, AlertRecord, AlertType, AppSettings, ClashConfig, ClashDiscoveryResult,
    ClashProxyInfo, EgressProbeResult, HealthStatus, HostStat, LiveConnection, ManagedApp,
    StatsRange, TrafficBucket, TrafficDailyBucket, TrafficSummary,
};
use rf_core::rules::rule_generator::GeneratedRuleSets;
use rf_proto::{GuardianConfig, GuardianStatus};

pub mod backends;
pub mod guardian_installer;
pub mod guardian_ipc;
mod stubs;

pub use backends::real_backends;
pub use stubs::{backends, StubClash, StubGuardian, StubProbe, StubStore, StubWatchdog};

// ---------------------------------------------------------------------------
// 错误类型
// ---------------------------------------------------------------------------

/// 集成层错误：统一表达"后端尚未接入"与真实后端错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrationError {
    /// 该能力尚未接入真实后端；参数为能力名称，用于界面提示。
    NotIntegrated(&'static str),
    /// 后端返回的错误。
    Backend(String),
}

impl IntegrationError {
    pub fn backend(message: impl Into<String>) -> Self {
        IntegrationError::Backend(message.into())
    }

    pub fn is_not_integrated(&self) -> bool {
        matches!(self, IntegrationError::NotIntegrated(_))
    }
}

impl std::fmt::Display for IntegrationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IntegrationError::NotIntegrated(name) => write!(f, "功能尚未接入：{name}"),
            IntegrationError::Backend(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for IntegrationError {}

// ---------------------------------------------------------------------------
// 集成层与界面之间传递的数据
// ---------------------------------------------------------------------------

/// 守护服务安装状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum GuardianInstallState {
    #[default]
    NotInstalled,
    InstalledUpToDate,
    UpdateRequired,
    BundledHelperMissing,
}

/// 实时围栏链路快照（看门狗每次巡检给出）。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LiveVPNStatus {
    pub consecutive_core_failures: u32,
    pub line_down_blocked: bool,
    pub line_down_reason: Option<String>,
    /// Unix 秒。
    pub checked_at: i64,
}

/// 看门狗推送给应用的事件（对应 macOS 版 `WatchdogService` 的各个回调）。
#[derive(Debug, Clone, PartialEq)]
// 事件由看门狗每轮巡检批量产生、随即被消费，按值携带完整快照更直观，无需为体积装箱。
#[allow(clippy::large_enum_variant)]
pub enum WatchdogEvent {
    HealthUpdated(HealthStatus, LiveVPNStatus),
    BlockStateChanged { blocked: bool, reason: Option<String> },
    AutoHealNeeded(Vec<String>),
    Alert(AlertType, String),
    ProxiesUpdated(BTreeMap<String, ClashProxyInfo>),
    RunningClientSwitchDetected(AccessMode),
}

/// 旁路巡检结果。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BypassScanResult {
    pub findings: Vec<BypassFinding>,
    pub emitted_alerts: Vec<AlertRecord>,
    /// Unix 秒。
    pub scanned_at: i64,
}

/// 疑似旁路直连的连接（对应 macOS 版 `BypassFinding`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassFinding {
    pub app_id: String,
    pub app_name: String,
    pub pid: u32,
    pub process_name: String,
    pub local_address: String,
    pub remote_address: String,
    pub protocol_name: String,
    /// Unix 秒。
    pub detected_at: i64,
}

/// 流量采集给出的一份快照。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrafficSnapshot {
    pub live_connections: Vec<LiveConnection>,
    pub emitted_alerts: Vec<AlertRecord>,
    pub per_app_active_counts: BTreeMap<String, usize>,
    pub off_route_app_ids: Vec<String>,
}

/// 看门狗当前使用的配置（对应 macOS 版 `TrafficPollingContext` 等上下文的并集）。
#[derive(Debug, Clone)]
pub struct WatchdogContext {
    pub settings: AppSettings,
    pub apps: Vec<ManagedApp>,
}

/// 修补请求：写入围栏规则并触发 Clash 热重载。
#[derive(Debug, Clone)]
pub struct PatchRequest {
    pub rule_sets: GeneratedRuleSets,
    pub outbound: String,
    pub allow_lan: bool,
}

/// 规则集（rule-provider）在 Clash 中的状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleProviderInfo {
    pub name: String,
    pub rule_count: Option<i64>,
}

// ---------------------------------------------------------------------------
// Trait 定义
// ---------------------------------------------------------------------------

/// Clash 客户端适配：配置发现、控制口请求、配置修补。
pub trait ClashGateway: Send {
    /// 发现本机全部 Clash 客户端配置。
    fn discover_all(&mut self) -> Vec<ClashDiscoveryResult>;
    /// 按首选客户端发现配置；`preferred_mode` 为 `None` 时返回第一个可用结果。
    fn discover(&mut self, preferred_mode: Option<AccessMode>) -> Option<ClashDiscoveryResult>;
    /// 返回指定客户端的全部候选端点。
    fn discover_candidates(&mut self, mode: AccessMode) -> Vec<ClashDiscoveryResult>;
    /// 读取指定客户端配置文件中的控制口密钥。
    fn read_secret(&mut self, mode: AccessMode) -> String;
    /// 在给定端点上读取出站列表；失败表示该端点不可用。
    fn probe(
        &mut self,
        candidate: &ClashDiscoveryResult,
        secret: &str,
    ) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError>;
    /// 用当前端点读取出站列表（含代理集合中的节点）。
    fn fetch_proxies(&mut self) -> Result<BTreeMap<String, ClashProxyInfo>, IntegrationError>;
    /// 读取 Clash 运行配置。
    fn fetch_config(&mut self) -> Result<ClashConfig, IntegrationError>;
    /// 读取规则集状态。
    fn fetch_rule_providers(&mut self) -> Result<Vec<RuleProviderInfo>, IntegrationError>;
    /// 触发一个规则集的热更新。
    fn update_rule_provider(&mut self, name: &str) -> Result<(), IntegrationError>;
    /// 读取当前连接快照。
    fn fetch_connections(&mut self) -> Result<Vec<ClashConnectionInfo>, IntegrationError>;
    /// 关闭一条连接。
    fn close_connection(&mut self, id: &str) -> Result<(), IntegrationError>;
    /// 按请求修补 Clash 配置并热重载；返回置顶规则校验是否通过。
    fn apply_and_reload(&mut self, request: &PatchRequest) -> Result<bool, IntegrationError>;
    /// 仅把规则集写入磁盘（Clash 离线时使用），不触发热重载。
    fn patch_files_on_disk(&mut self, request: &PatchRequest) -> Result<(), IntegrationError>;
    /// 生成供用户复制的覆写配置片段（flclash YAML 或 Verge Script.js）。
    fn override_snippet(&mut self, settings: &AppSettings, rule_sets: &GeneratedRuleSets) -> Result<String, IntegrationError>;
}

/// 连接快照中的一条连接（界面与关闭连接所需的字段）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashConnectionInfo {
    pub id: String,
    pub process_path: String,
    pub process_name: String,
}

/// 守护服务生命周期与 IPC。
pub trait GuardianGateway: Send {
    /// 守护服务的安装状态。
    fn install_state(&mut self) -> GuardianInstallState;
    /// 守护进程是否正在运行。
    fn is_running(&mut self) -> bool;
    /// 安装守护服务（需要管理员授权）。
    fn install(&mut self) -> Result<(), IntegrationError>;
    /// 卸载守护服务并清理特权文件（需要管理员授权）。
    fn revoke(&mut self) -> Result<(), IntegrationError>;
    /// 启动守护进程（已安装时）。
    fn start(&mut self) -> Result<(), IntegrationError>;
    /// 读取守护进程状态；IPC 不可达时返回错误。
    fn status(&mut self) -> Result<GuardianStatus, IntegrationError>;
    /// 下发配置；返回下发后的守护进程状态。
    fn sync_config(&mut self, config: &GuardianConfig) -> Result<GuardianStatus, IntegrationError>;
    /// 请求守护进程刷新系统 DNS 缓存。
    fn flush_dns(&mut self) -> Result<GuardianStatus, IntegrationError>;
}

/// 看门狗：定时巡检围栏链路健康，并通过 [`WatchdogRunner::poll`] 交回事件。
pub trait Watchdog: Send {
    /// 用最新配置启动（或更新）看门狗；`armed` 表示出站已配置、应开始武装。
    fn configure(&mut self, context: &WatchdogContext, armed: bool);
    /// 更新看门狗对规则条数的预期。
    fn set_expected_rule_counts(&mut self, managed: usize, block: usize);
    /// 配置修补期间暂停巡检判定，避免误报。
    fn set_config_reloading(&mut self, reloading: bool);
    /// 取出目前已产生的全部事件。
    fn poll(&mut self) -> Vec<WatchdogEvent>;
}

/// 出口 IP 探针与旁路巡检。
pub trait ProbeGateway: Send {
    /// 运行一次出口 IP 探测。
    fn run_egress_probe(
        &mut self,
        expected_ip: &str,
    ) -> Result<EgressProbeResult, IntegrationError>;
    /// 运行一次旁路直连巡检。
    fn run_bypass_scan(
        &mut self,
        apps: &[ManagedApp],
        clash_api_url: &str,
    ) -> Result<BypassScanResult, IntegrationError>;
    /// 取出周期巡检已产生的结果。
    fn poll_bypass_scan(&mut self) -> Vec<BypassScanResult>;
}

/// 本地持久化与流量采集。
pub trait Store: Send {
    fn load_settings(&mut self) -> Result<AppSettings, IntegrationError>;
    fn save_settings(&mut self, settings: &AppSettings) -> Result<(), IntegrationError>;
    fn load_apps(&mut self) -> Result<Vec<ManagedApp>, IntegrationError>;
    fn upsert_app(&mut self, app: &ManagedApp) -> Result<(), IntegrationError>;
    fn set_app_enabled(&mut self, app_id: &str, enabled: bool) -> Result<(), IntegrationError>;
    fn update_extra_paths(
        &mut self,
        app_id: &str,
        paths: &[String],
    ) -> Result<(), IntegrationError>;
    fn delete_app(&mut self, app_id: &str) -> Result<(), IntegrationError>;
    fn insert_alert(&mut self, alert: &AlertRecord) -> Result<AlertRecord, IntegrationError>;
    fn recent_alerts(&mut self, limit: usize) -> Result<Vec<AlertRecord>, IntegrationError>;
    fn clear_alerts(&mut self) -> Result<(), IntegrationError>;
    /// 取出流量采集已产生的快照。
    fn poll_traffic(&mut self) -> Result<TrafficSnapshot, IntegrationError>;
    /// 汇总流量：`app_id` 为 `None` 时统计全部围栏内应用。
    fn traffic_summary(
        &mut self,
        app_id: Option<&str>,
        range: StatsRange,
        now: i64,
    ) -> Result<TrafficSummary, IntegrationError>;
    fn hourly_buckets(
        &mut self,
        app_id: Option<&str>,
        since: i64,
        until: i64,
    ) -> Result<Vec<TrafficBucket>, IntegrationError>;
    fn daily_buckets(
        &mut self,
        app_id: Option<&str>,
        range: StatsRange,
        now: i64,
    ) -> Result<Vec<TrafficDailyBucket>, IntegrationError>;
    fn top_hosts(
        &mut self,
        app_id: &str,
        range: StatsRange,
        limit: usize,
        now: i64,
    ) -> Result<Vec<HostStat>, IntegrationError>;
    fn clear_traffic_stats(&mut self) -> Result<(), IntegrationError>;
    /// 读取手动保存的 Clash 控制口密钥。
    fn load_manual_secret(&mut self) -> Result<Option<String>, IntegrationError>;
    /// 保存手动密钥。
    fn save_manual_secret(&mut self, secret: &str) -> Result<(), IntegrationError>;
    /// 删除手动密钥。
    fn delete_manual_secret(&mut self) -> Result<(), IntegrationError>;
}

/// 一组后端，供 [`crate::app::AppCoordinator`] 使用。
pub struct Backends {
    pub clash: Box<dyn ClashGateway>,
    pub guardian: Box<dyn GuardianGateway>,
    pub watchdog: Box<dyn Watchdog>,
    pub probe: Box<dyn ProbeGateway>,
    pub store: Box<dyn Store>,
}
