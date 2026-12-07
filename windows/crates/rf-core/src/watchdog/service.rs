//! 线路健康看门狗服务（对应 Swift `WatchdogService`）。
//!
//! 周期巡检 Clash 内核：控制接口可达性、运行模式是否为 `Rule`、置顶双规则集是否生效、
//! 围栏内应用的出站是否合规；据此维护健康快照、发出告警，并在出站不合规时触发线路阻断。
//! 看门狗**不冻结进程、不结束进程**，它对系统的唯一主动操作是请求 Clash 关闭全部连接。
//!
//! 行为要点（与 Swift 版一致）：
//! - **连续两次探测失败才判定内核失联**，单次抖动只记录为告警。
//! - **重载抑制窗口**：配置重载期间以及重载结束后一段时间内，不做延迟探测、不触发自动修复，
//!   避免把重载瞬间的状态误判为故障。
//! - **瞬时失败保留上次状态**：单次代理列表拉取失败、或处于重载窗口内时，保留上一次合规的
//!   出站判定，不误触发线路阻断。
//! - **切换屏障**：配置变更期间调用 [`WatchdogService::begin_config_reload`] /
//!   [`WatchdogService::end_config_reload`]。窗口内看门狗不做延迟探测与自动修复；
//!   GUI 与守护进程通过 [`LiveVPNStatus::in_reload_suppression`] 得知屏障是否生效。
//!
//! 设计取舍：
//! - Clash 接口通过 [`ClashProbes`] 抽象为看门狗所需的最小能力。`clash/api_client.rs` 的
//!   真实客户端应实现此 trait；测试提供确定性的 mock。两者对接由协调者在合并时处理。
//! - 规则顺序与出站合规的校验通过 [`RuleValidation`] 抽象，校验逻辑本身位于
//!   `clash/rule_validator.rs`。
//! - TUN 接口探测通过 [`TunProbe`] 注入，内核进程来源通过 [`CoreProcessSource`] 注入。
//! - 回调通过 [`WatchdogEvents`] trait 发出。事件在 `poll_once` 返回前同步派发，实现方不得
//!   在回调中再次调用同一个看门狗（内部有互斥锁，会死锁）。
//! - `poll_once` 是确定性的：时间由调用方传入，不读取系统时钟，便于测试。
//!
//! 公开接口：
//! - [`WatchdogService`]、[`WatchdogConfig`]
//! - [`WatchdogService::poll_once`]
//! - [`WatchdogService::detect_active_client_switch`]
//! - [`WatchdogService::live_vpn_status`]
//! - [`LiveVPNStatus`]
//! - [`ClashProbes`]、[`ClashProbeError`]
//! - [`RuleValidation`]
//! - [`WatchdogEvents`]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use crate::models::{
    AccessMode, AlertType, AppSettings, ClashConfig, ClashDNSConfig, ClashProxyInfo, ClashRule,
    ClashRuleProvidersResponse, ClashRulesResponse, HealthStatus, OutboundSafetyStatus,
    RuleOrderValidation,
};
use crate::watchdog::core_process_monitor::{CoreProcessInfo, CoreProcessMonitor, CoreProcessSource};
use crate::watchdog::protection_evaluator::CORE_DOWN_FAILURE_THRESHOLD;
use crate::verification::tun_inspector::{TunProbe, TUNInterfaceInfo, TUNInterfaceInspector};

/// 看门狗所需的 Clash 接口能力（最小依赖面）。
pub trait ClashProbes: Send + Sync {
    /// 读取运行配置（`GET /configs`）。
    fn get_config(&self) -> Result<ClashConfig, ClashProbeError>;
    /// 读取规则列表（`GET /rules`）。
    fn get_rules(&self) -> Result<ClashRulesResponse, ClashProbeError>;
    /// 读取规则集列表（`GET /providers/rules`）。
    fn get_rule_providers(&self) -> Result<ClashRuleProvidersResponse, ClashProbeError>;
    /// 读取代理列表（`GET /proxies`）。
    fn get_proxies(&self) -> Result<BTreeMap<String, ClashProxyInfo>, ClashProbeError>;
    /// 测量某个出站的延迟（`GET /proxies/{name}/delay`）。
    fn measure_proxy_delay(&self, name: &str, test_url: &str, timeout_ms: i64) -> Result<i64, ClashProbeError>;
    /// 请求 Clash 关闭全部连接（`DELETE /connections`）。
    fn close_all_connections(&self) -> Result<(), ClashProbeError>;
}

/// Clash 接口调用错误。对应 Swift 版看门狗所依赖的 `ClashAPIError`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashProbeError {
    Timeout,
    Network(String),
    Http { status_code: u16, body: String },
    Decoding(String),
}

impl std::fmt::Display for ClashProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Timeout => f.write_str("Clash API 请求超时"),
            Self::Network(message) => write!(f, "Clash API 连接失败：{message}"),
            Self::Http { status_code, body } => write!(f, "Clash API 返回 HTTP {status_code}：{body}"),
            Self::Decoding(message) => write!(f, "Clash API 响应解析失败：{message}"),
        }
    }
}

impl std::error::Error for ClashProbeError {}

/// 规则校验能力（规则顺序与出站合规），由 `clash/rule_validator.rs` 实现。
///
/// 看门狗只依赖这两个纯函数；抽象为 trait 是为了让看门狗在规则校验模块就位之前即可测试。
pub trait RuleValidation: Send + Sync {
    /// 校验置顶规则顺序：阻断规则集必须排在专线规则集之前，且其前面只有白名单规则。
    fn validate_rule_order(
        &self,
        rules: &[ClashRule],
        block_provider_name: &str,
        managed_provider_name: &str,
        outbound_name: &str,
        allow_lan: bool,
    ) -> RuleOrderValidation;

    /// 校验目标出站是否为合规的独立代理叶子节点。
    fn validate_outbound_safety(
        &self,
        outbound_name: &str,
        proxies: &BTreeMap<String, ClashProxyInfo>,
    ) -> OutboundSafetyStatus;
}

/// 看门狗发出的事件（对应 Swift 版的各个回调）。
///
/// 全部方法都有空实现，调用方只需覆盖关心的事件。
pub trait WatchdogEvents: Send + Sync {
    /// 每次巡检结束后调用，附带最新的健康快照与实时状态。
    fn health_updated(&self, _health: &HealthStatus, _live: &LiveVPNStatus) {}

    /// 线路阻断状态发生变化时调用。
    fn block_state_changed(&self, _blocked: bool, _reason: Option<&str>) {}

    /// VPN 已开但规则未生效、需要调用方尝试自动修复时调用（已限频）。
    fn auto_heal_needed(&self, _reasons: &[String]) {}

    /// 某类告警首次出现时调用（同一类告警持续期间不重复发出）。
    fn alert(&self, _alert_type: AlertType, _detail: &str) {}

    /// 代理列表发生变化时调用，附带最新快照。
    fn proxies_updated(&self, _proxies: &BTreeMap<String, ClashProxyInfo>) {}

    /// 检测到用户切换到另一个正在运行的受支持客户端时调用（已限频）。
    fn running_client_switch_detected(&self, _new_mode: AccessMode) {}
}

/// 看门狗的可调参数（对应 Swift 版构造函数的各个可选参数）。
#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    /// 两次巡检之间的间隔（毫秒）。
    pub poll_interval_ms: u64,
    /// 两次延迟探测之间的最小间隔（秒）。
    pub delay_probe_interval_secs: f64,
    /// 配置重载结束后仍处于抑制状态的时长（秒）。
    pub reload_cooldown_secs: f64,
    /// 两次自动修复之间的最小间隔（秒）。
    pub auto_heal_cooldown_secs: f64,
    /// 两次内核进程扫描之间的最小间隔（秒）。
    pub core_process_scan_interval_secs: f64,
    /// 同一目标客户端的两次切换提示之间的最小间隔（秒）。
    pub client_switch_notification_cooldown_secs: f64,
    /// 延迟探测的超时（毫秒）。
    pub delay_timeout_ms: i64,
    /// 延迟探测使用的测试地址，按顺序尝试，第一个成功即返回。
    pub delay_test_urls: Vec<String>,
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        Self {
            poll_interval_ms: Self::DEFAULT_POLL_INTERVAL_MS,
            delay_probe_interval_secs: Self::DEFAULT_DELAY_PROBE_INTERVAL_SECS,
            reload_cooldown_secs: Self::DEFAULT_RELOAD_COOLDOWN_SECS,
            auto_heal_cooldown_secs: Self::DEFAULT_AUTO_HEAL_COOLDOWN_SECS,
            core_process_scan_interval_secs: Self::DEFAULT_CORE_PROCESS_SCAN_INTERVAL_SECS,
            client_switch_notification_cooldown_secs: Self::DEFAULT_CLIENT_SWITCH_NOTIFICATION_COOLDOWN_SECS,
            delay_timeout_ms: Self::DEFAULT_DELAY_TIMEOUT_MS,
            delay_test_urls: Self::default_delay_test_urls(),
        }
    }
}

/// 实时 VPN 与围栏链路状态快照（对应 Swift `LiveVPNStatus`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveVPNStatus {
    pub core_reachable: bool,
    pub tun_config_enabled: bool,
    pub tun_interface_active: bool,
    pub tun_interfaces: Vec<TUNInterfaceInfo>,
    pub is_rule_mode: bool,
    pub rules_valid: bool,
    pub outbound_safety: OutboundSafetyStatus,
    pub consecutive_core_failures: usize,
    pub line_down_blocked: bool,
    pub line_down_reason: Option<String>,
    pub external_core_processes: Vec<CoreProcessInfo>,
    /// 当前是否处于配置重载抑制窗口内（切换屏障是否生效）。
    pub in_reload_suppression: bool,
    /// 最近一次巡检的时间（Unix 秒）。
    pub checked_at: i64,
}

impl LiveVPNStatus {
    /// VPN 是否在运行：控制口可达、配置启用了 TUN、且真实 TUN 网卡存在。
    pub fn is_vpn_active(&self) -> bool {
        self.core_reachable && self.tun_config_enabled && self.tun_interface_active
    }

    /// 是否完全健康：VPN 运行中、处于 Rule 模式、规则有效且出站合规。
    pub fn is_fully_healthy(&self) -> bool {
        self.core_reachable
            && self.tun_config_enabled
            && self.tun_interface_active
            && self.is_rule_mode
            && self.rules_valid
            && self.outbound_safety.is_valid()
    }
}

impl WatchdogConfig {
    /// 默认巡检间隔：500 毫秒。
    pub const DEFAULT_POLL_INTERVAL_MS: u64 = 500;
    /// 默认延迟探测间隔：15 秒。
    pub const DEFAULT_DELAY_PROBE_INTERVAL_SECS: f64 = 15.0;
    /// 默认重载冷却：6 秒。
    pub const DEFAULT_RELOAD_COOLDOWN_SECS: f64 = 6.0;
    /// 默认自动修复冷却：15 秒。
    pub const DEFAULT_AUTO_HEAL_COOLDOWN_SECS: f64 = 15.0;
    /// 默认内核进程扫描间隔：2 秒。
    pub const DEFAULT_CORE_PROCESS_SCAN_INTERVAL_SECS: f64 = 2.0;
    /// 默认客户端切换提示冷却：3 秒。
    pub const DEFAULT_CLIENT_SWITCH_NOTIFICATION_COOLDOWN_SECS: f64 = 3.0;
    /// 默认延迟探测超时：5000 毫秒。
    pub const DEFAULT_DELAY_TIMEOUT_MS: i64 = 5_000;

    /// 默认延迟探测地址。
    pub fn default_delay_test_urls() -> Vec<String> {
        [
            "https://www.gstatic.com/generate_204",
            "http://cp.cloudflare.com/generate_204",
        ]
        .iter()
        .map(|url| String::from(*url))
        .collect()
    }
}

/// 看门狗的可变状态（由互斥锁保护，对应 Swift 版 actor 的隔离状态）。
struct WatchdogState {
    armed: bool,
    settings: AppSettings,
    /// 当前可用的 Clash 客户端；为 `None` 时表示没有客户端，巡检按内核失联处理。
    probes: Option<Arc<dyn ClashProbes>>,
    health: HealthStatus,
    consecutive_core_failures: usize,
    line_down_blocked: bool,
    line_down_reason: Option<String>,
    last_proxies: BTreeMap<String, ClashProxyInfo>,
    /// 本次巡检中代理列表发生变化时，待派发给调用方的最新快照。
    pending_proxies_snapshot: Option<BTreeMap<String, ClashProxyInfo>>,

    is_reloading_config: bool,
    reload_ended_at: Option<f64>,
    last_delay_probe_at: Option<f64>,
    last_auto_heal_at: Option<f64>,
    last_core_process_scan_at: Option<f64>,
    last_switch_notification_at: Option<f64>,
    last_switch_notified_mode: Option<AccessMode>,
    last_dns_fallback_read_at: Option<f64>,
    cached_dns_fallback: Option<ClashDNSConfig>,
    /// 配置未提供 DNS 段时的回退来源，参数为访问模式。
    dns_fallback: Option<Arc<dyn Fn(AccessMode) -> Option<ClashDNSConfig> + Send + Sync>>,
    consecutive_proxies_fetch_failures: usize,
    expected_managed_rule_count: usize,
    expected_block_rule_count: usize,
    last_external_core_processes: Vec<CoreProcessInfo>,
    last_tun_interfaces: Vec<TUNInterfaceInfo>,
    previous_live_vpn_active: bool,

    /// 已发出的告警类别，避免高频轮询重复刷屏。
    active_alert_flags: std::collections::HashSet<AlertType>,
}

impl WatchdogState {
    fn new(settings: AppSettings, probes: Option<Arc<dyn ClashProbes>>) -> Self {
        Self {
            armed: false,
            settings,
            probes,
            health: HealthStatus::default(),
            consecutive_core_failures: 0,
            line_down_blocked: false,
            line_down_reason: None,
            last_proxies: BTreeMap::new(),
            pending_proxies_snapshot: None,
            is_reloading_config: false,
            reload_ended_at: None,
            last_delay_probe_at: None,
            last_auto_heal_at: None,
            last_core_process_scan_at: None,
            last_switch_notification_at: None,
            last_switch_notified_mode: None,
            last_dns_fallback_read_at: None,
            cached_dns_fallback: None,
            dns_fallback: None,
            consecutive_proxies_fetch_failures: 0,
            expected_managed_rule_count: 0,
            expected_block_rule_count: 0,
            last_external_core_processes: Vec::new(),
            last_tun_interfaces: Vec::new(),
            previous_live_vpn_active: false,
            active_alert_flags: std::collections::HashSet::new(),
        }
    }
}

/// 看门狗所依赖的外部能力。
struct WatchdogDependencies {
    rule_validation: Arc<dyn RuleValidation>,
    tun_probe: Arc<dyn TunProbe>,
    core_source: Arc<dyn CoreProcessSource>,
    events: Arc<dyn WatchdogEvents>,
}

/// 线路健康看门狗服务。
///
/// 内部状态由互斥锁保护；所有方法接收 `&self`，可在多个线程间共享。
/// **回调在持锁期间派发**，事件处理方不得回调同一个看门狗。
pub struct WatchdogService {
    state: Mutex<WatchdogState>,
    deps: WatchdogDependencies,
    config: WatchdogConfig,
}

impl WatchdogService {
    /// 创建看门狗。
    ///
    /// `probes` 为 `None` 时表示当前没有可用的 Clash 客户端，巡检将按内核失联处理。
    pub fn new(
        settings: AppSettings,
        probes: Option<Arc<dyn ClashProbes>>,
        rule_validation: Arc<dyn RuleValidation>,
        tun_probe: Arc<dyn TunProbe>,
        core_source: Arc<dyn CoreProcessSource>,
        events: Arc<dyn WatchdogEvents>,
        config: WatchdogConfig,
    ) -> Self {
        let delay_test_urls = if config.delay_test_urls.is_empty() {
            WatchdogConfig::default_delay_test_urls()
        } else {
            config.delay_test_urls.clone()
        };
        let mut config = config;
        config.delay_test_urls = delay_test_urls;
        Self {
            state: Mutex::new(WatchdogState::new(settings, probes)),
            deps: WatchdogDependencies {
                rule_validation,
                tun_probe,
                core_source,
                events,
            },
            config,
        }
    }

    /// 设置配置未提供 DNS 段时的回退来源。
    pub fn set_dns_config_fallback(
        &self,
        fallback: Option<Arc<dyn Fn(AccessMode) -> Option<ClashDNSConfig> + Send + Sync>>,
    ) {
        self.state.lock().unwrap().dns_fallback = fallback;
    }

    /// 是否已手动启用监控。
    pub fn armed(&self) -> bool {
        self.state.lock().unwrap().armed
    }

    /// 启用监控。
    pub fn arm(&self) {
        self.state.lock().unwrap().armed = true;
    }

    /// 停用监控。若已配置专属出站，看门狗仍会继续巡检（见 [`Self::effective_armed`]）。
    pub fn disarm(&self) {
        self.state.lock().unwrap().armed = false;
    }

    /// 实际是否处于监控状态：已手动启用，或已配置专属出站（重启后自动恢复监控）。
    pub fn effective_armed(&self) -> bool {
        let state = self.state.lock().unwrap();
        state.armed || state.settings.has_configured_outbound()
    }

    /// 当前设置。
    pub fn settings(&self) -> AppSettings {
        self.state.lock().unwrap().settings.clone()
    }

    /// 最近一次的健康快照。
    pub fn health(&self) -> HealthStatus {
        self.state.lock().unwrap().health.clone()
    }

    /// 连续探测失败次数。
    pub fn consecutive_core_failures(&self) -> usize {
        self.state.lock().unwrap().consecutive_core_failures
    }

    /// 线路是否因出站不合规而被阻断。
    pub fn line_down_blocked(&self) -> bool {
        self.state.lock().unwrap().line_down_blocked
    }

    /// 最近一次获取到的代理列表。
    pub fn last_proxies(&self) -> BTreeMap<String, ClashProxyInfo> {
        self.state.lock().unwrap().last_proxies.clone()
    }
}

impl WatchdogService {
    /// 更新设置。总开关关闭时立即解除线路阻断并通知调用方。
    ///
    /// 访问模式或专属出站变化时，清空与之相关的缓存与失败计数。
    pub fn update_settings(&self, new_settings: AppSettings) {
        let mut state = self.state.lock().unwrap();
        let previous_master_enabled = state.settings.master_enabled;
        let mode_changed = state.settings.access_mode != new_settings.access_mode;
        let outbound_changed = state.settings.wg_outbound_name != new_settings.wg_outbound_name
            || state.settings.has_configured_outbound() != new_settings.has_configured_outbound();

        if mode_changed {
            state.last_dns_fallback_read_at = None;
            state.cached_dns_fallback = None;
            state.last_switch_notification_at = None;
            state.last_switch_notified_mode = None;
        }
        if mode_changed || outbound_changed {
            state.consecutive_proxies_fetch_failures = 0;
        }

        state.settings = new_settings;

        if !state.settings.master_enabled {
            let was_blocked = state.line_down_blocked;
            state.line_down_blocked = false;
            state.line_down_reason = None;
            if previous_master_enabled {
                state.active_alert_flags.remove(&AlertType::RuleMissing);
                state.active_alert_flags.remove(&AlertType::OutboundFallback);
                state.active_alert_flags.remove(&AlertType::TunOff);
            }
            if was_blocked {
                self.deps.events.block_state_changed(false, Some("围栏总开关已关闭"));
            }
        } else if !previous_master_enabled && state.settings.master_enabled {
            state.last_auto_heal_at = None;
        }
    }

    /// 切换 Clash 客户端。切换后下一次巡检会立即发出新的代理列表快照。
    pub fn update_client(&self, probes: Option<Arc<dyn ClashProbes>>) {
        let mut state = self.state.lock().unwrap();
        state.probes = probes;
        state.last_proxies.clear();
        state.last_switch_notification_at = None;
        state.last_switch_notified_mode = None;
        state.consecutive_proxies_fetch_failures = 0;
    }

    /// 设置预期规则数。某个预期规则数首次从 0 变为非 0 时，重置自动修复冷却，
    /// 使下一次巡检能立即触发修复。
    pub fn update_expected_rule_counts(&self, managed: usize, block: usize) {
        let mut state = self.state.lock().unwrap();
        let became_nonzero_managed = state.expected_managed_rule_count == 0 && managed > 0;
        let became_nonzero_block = state.expected_block_rule_count == 0 && block > 0;
        if became_nonzero_managed || became_nonzero_block {
            state.last_auto_heal_at = None;
        }
        state.expected_managed_rule_count = managed;
        state.expected_block_rule_count = block;
    }

    /// 开始一次配置重载：进入重载抑制窗口。
    ///
    /// `_now` 参数仅为与 Swift 版的调用签名对应而保留：开始重载的时刻不参与任何判断，
    /// 抑制时长从 [`Self::end_config_reload`] 的时刻起算。
    pub fn begin_config_reload(&self, _now: f64) {
        let mut state = self.state.lock().unwrap();
        state.is_reloading_config = true;
        state.reload_ended_at = None;
    }

    /// 结束一次配置重载：抑制窗口再持续配置的冷却时长。
    pub fn end_config_reload(&self, now: f64) {
        let mut state = self.state.lock().unwrap();
        state.is_reloading_config = false;
        state.reload_ended_at = Some(now);
        state.last_dns_fallback_read_at = None;
    }

    /// 当前是否处于重载抑制窗口内。
    pub fn is_in_reload_suppression_window(&self, now: f64) -> bool {
        let state = self.state.lock().unwrap();
        Self::in_reload_suppression(&state, now, self.config.reload_cooldown_secs)
    }

    fn in_reload_suppression(state: &WatchdogState, now: f64, reload_cooldown_secs: f64) -> bool {
        if state.is_reloading_config {
            return true;
        }
        match state.reload_ended_at {
            Some(ended_at) => now - ended_at < reload_cooldown_secs,
            None => false,
        }
    }

    /// 当前实时状态快照。抑制窗口的判定以最近一次巡检的时刻为准。
    pub fn live_vpn_status(&self) -> LiveVPNStatus {
        let state = self.state.lock().unwrap();
        Self::build_live_status(&state, self.config.reload_cooldown_secs)
    }

    fn build_live_status(state: &WatchdogState, reload_cooldown_secs: f64) -> LiveVPNStatus {
        LiveVPNStatus {
            core_reachable: state.health.core_reachable,
            tun_config_enabled: state.health.tun_config_enabled,
            tun_interface_active: state.health.tun_interface_active,
            tun_interfaces: state.last_tun_interfaces.clone(),
            is_rule_mode: state.health.is_rule_mode(),
            rules_valid: state.health.rules_valid,
            outbound_safety: state.health.outbound_safety.clone(),
            consecutive_core_failures: state.consecutive_core_failures,
            line_down_blocked: state.line_down_blocked,
            line_down_reason: state.line_down_reason.clone(),
            external_core_processes: state.last_external_core_processes.clone(),
            in_reload_suppression: Self::in_reload_suppression(state, state.health.checked_at as f64, reload_cooldown_secs),
            checked_at: state.health.checked_at,
        }
    }
}

impl WatchdogService {
    /// 执行一次巡检并返回最新的健康快照。
    ///
    /// `now` 为当前时间（Unix 秒），由调用方传入。`force_delay_probe` 为真时忽略延迟探测间隔。
    ///
    /// 事件在返回前同步派发；派发期间持有内部锁，事件处理方不得回调同一个看门狗。
    pub fn poll_once(&self, now: f64, force_delay_probe: bool) -> HealthStatus {
        let mut state = self.state.lock().unwrap();

        // 1. 始终从系统探测真实 TUN 网卡，绝不轻信 Clash 配置里的 tun.enable
        let active_tuns = self.active_tun_interfaces(&state);
        state.last_tun_interfaces = active_tuns.clone();
        let tun_active = !active_tuns.is_empty();
        let tun_addresses: Vec<String> = active_tuns.iter().flat_map(|tun| tun.addresses.clone()).collect();

        // 2. 周期刷新外部 Clash 内核进程快照
        if self.core_process_scan_due(&state, now) {
            state.last_external_core_processes = self.scan_external_core_processes();
            state.last_core_process_scan_at = Some(now);
        }

        // 未处于监控状态时，仅更新被动状态，不触发阻断或告警
        if !Self::is_effectively_armed(&state) {
            self.passive_poll(&mut state, tun_active, tun_addresses, now);
            return state.health.clone();
        }

        let in_reload_suppression = Self::in_reload_suppression(&state, now, self.config.reload_cooldown_secs);

        // 3. 探测控制口。没有可用客户端、或读取配置失败，都按内核不可达处理。
        let config = match state.probes.as_ref() {
            Some(probes) => probes.get_config().ok(),
            None => None,
        };
        let Some(config) = config else {
            return self.handle_core_unreachable(&mut state, tun_active, tun_addresses, in_reload_suppression, now);
        };

        // 控制口恢复可达
        state.consecutive_core_failures = 0;
        state.active_alert_flags.remove(&AlertType::CoreDown);

        // 4. 读取配置并刷新与 VPN 启停相关的冷却
        let mode = config.mode.clone().unwrap_or_default();
        let tun_config_enabled = config.tun.as_ref().and_then(|tun| tun.enable).unwrap_or(false);
        let live_vpn_active = tun_active && tun_config_enabled;
        if !state.previous_live_vpn_active && live_vpn_active {
            state.last_auto_heal_at = None;
            state.consecutive_core_failures = 0;
            state.consecutive_proxies_fetch_failures = 0;
        }
        let resolved_dns = config.dns.clone().or_else(|| self.read_cached_dns_fallback(&mut state, now));
        let dns_respect_rules = resolved_dns.as_ref().and_then(|dns| dns.respect_rules).unwrap_or(false);
        let dns_ipv6_enabled = resolved_dns.as_ref().and_then(|dns| dns.ipv6).unwrap_or(false);

        // 5. 校验规则、规则集与出站合规
        let (rules_valid, rule_issues) = self.validate_rules(&state);
        let outbound_safety = self.resolve_outbound_safety(&mut state, in_reload_suppression);

        // 6. 出站合规状态机：必要时阻断线路并关闭存量连接
        self.update_line_down_block_state(&mut state, &outbound_safety, in_reload_suppression);

        // 7. 延迟探测（重载窗口内完全抑制）
        let (outbound_delay_ms, outbound_delay_error) = self.probe_outbound_delay(
            &mut state,
            &outbound_safety,
            in_reload_suppression,
            now,
            force_delay_probe,
        );

        // 8. 组装全新的健康快照
        let new_health = HealthStatus {
            core_reachable: true,
            tun_config_enabled,
            tun_interface_active: tun_active,
            tun_addresses,
            mode,
            rules_valid,
            rule_validation_issues: rule_issues.clone(),
            ipv6_enabled: config.ipv6.unwrap_or(false),
            dns_respect_rules,
            dns_ipv6_enabled,
            find_process_mode: config.find_process_mode.clone().unwrap_or_default(),
            outbound_safety,
            outbound_delay_ms,
            outbound_delay_error,
            checked_at: now as i64,
        };
        state.health = new_health.clone();
        state.previous_live_vpn_active = new_health.is_vpn_active();

        // 9. 边沿触发告警
        self.emit_transition_alerts(&mut state, &new_health, in_reload_suppression);

        // 10. 自愈触发：VPN 已开但规则未生效或不是 Rule 模式（限频）

        self.maybe_request_auto_heal(&mut state, &new_health, in_reload_suppression, now);

        // 11. 派发事件
        let live = Self::build_live_status(&state, self.config.reload_cooldown_secs);
        self.deps.events.health_updated(&new_health, &live);
        if let Some(updated) = state.pending_proxies_snapshot.take() {
            self.deps.events.proxies_updated(&updated);
        }

        self.notify_running_client_switch_if_needed(&mut state, now);

        new_health
    }

    /// 判断是否处于监控状态：已手动启用，或已配置专属出站。
    fn is_effectively_armed(state: &WatchdogState) -> bool {
        state.armed || state.settings.has_configured_outbound()
    }

    fn active_tun_interfaces(&self, state: &WatchdogState) -> Vec<TUNInterfaceInfo> {
        // 探测失败时与 Swift 版一致：按没有活跃 TUN 处理，不中断巡检。
        let _ = state;
        let adapters = self.deps.tun_probe.adapters().unwrap_or_default();
        TUNInterfaceInspector::active_tun_interfaces(&adapters)
    }

    fn core_process_scan_due(&self, state: &WatchdogState, now: f64) -> bool {
        match state.last_core_process_scan_at {
            None => true,
            Some(last) => now - last >= self.config.core_process_scan_interval_secs,
        }
    }

    fn scan_external_core_processes(&self) -> Vec<CoreProcessInfo> {
        // 与 Swift 版一致：读取进程列表失败时按"未发现"处理，不中断巡检。
        let processes = self.deps.core_source.processes().unwrap_or_default();
        CoreProcessMonitor::<()>::classify_processes(processes, false)
    }
}

impl WatchdogService {
    /// 未处于监控状态时的巡检：只更新被动的 TUN 状态，不触发阻断或告警。
    fn passive_poll(
        &self,
        state: &mut WatchdogState,
        tun_active: bool,
        tun_addresses: Vec<String>,
        now: f64,
    ) {
        if !state.settings.master_enabled && state.line_down_blocked {
            state.line_down_blocked = false;
            state.line_down_reason = None;
            self.deps.events.block_state_changed(false, Some("围栏总开关已关闭"));
        }
        state.health.tun_interface_active = tun_active;
        state.health.tun_addresses = tun_addresses;
        state.health.checked_at = now as i64;
        state.previous_live_vpn_active = state.health.is_vpn_active();
        let live = Self::build_live_status(state, self.config.reload_cooldown_secs);
        let health = state.health.clone();
        self.deps.events.health_updated(&health, &live);
        self.notify_running_client_switch_if_needed(state, now);
    }

    /// 控制口不可达时的处理。
    ///
    /// 重载抑制窗口内不累加失败次数；连续失败达到阈值才判定内核失联，此前保留先前的
    /// 模式与规则状态，只同步实时的 TUN 状态。
    fn handle_core_unreachable(
        &self,
        state: &mut WatchdogState,
        tun_active: bool,
        tun_addresses: Vec<String>,
        in_reload_suppression: bool,
        now: f64,
    ) -> HealthStatus {
        // 重新扫描内核进程：控制口刚变得不可达时，进程列表的变化对判断切换客户端很重要。
        if state.last_core_process_scan_at != Some(now) {
            state.last_external_core_processes = self.scan_external_core_processes();
            state.last_core_process_scan_at = Some(now);
        }

        if !in_reload_suppression {
            state.consecutive_core_failures += 1;
        }

        if state.consecutive_core_failures >= CORE_DOWN_FAILURE_THRESHOLD {
            let down_health = HealthStatus {
                core_reachable: false,
                tun_config_enabled: false,
                tun_interface_active: tun_active,
                tun_addresses,
                mode: String::new(),
                rules_valid: false,
                rule_validation_issues: vec![String::from("Clash 内核不可达")],
                ipv6_enabled: false,
                dns_respect_rules: false,
                dns_ipv6_enabled: false,
                find_process_mode: String::new(),
                outbound_safety: Self::unconfigured_or_missing_outbound(&state.settings),
                outbound_delay_ms: None,
                outbound_delay_error: None,
                checked_at: now as i64,
            };
            state.health = down_health;
            self.emit_alert_once(state, AlertType::CoreDown, &format!(
                "Clash 控制口连续 {} 次探测失败",
                state.consecutive_core_failures
            ));
        } else {
            state.health.core_reachable = false;
            state.health.tun_interface_active = tun_active;
            state.health.tun_addresses = tun_addresses;
            state.health.checked_at = now as i64;
        }

        if !state.settings.master_enabled && state.line_down_blocked {
            state.line_down_blocked = false;
            state.line_down_reason = None;
            self.deps.events.block_state_changed(false, Some("围栏总开关已关闭"));
        }

        state.previous_live_vpn_active = state.health.is_vpn_active();
        let live = Self::build_live_status(state, self.config.reload_cooldown_secs);
        let health = state.health.clone();
        self.deps.events.health_updated(&health, &live);
        self.notify_running_client_switch_if_needed(state, now);
        health
    }

    /// 已配置专属出站时返回「缺失」，否则返回「未配置」。
    fn unconfigured_or_missing_outbound(settings: &AppSettings) -> OutboundSafetyStatus {
        if settings.has_configured_outbound() {
            OutboundSafetyStatus::Missing(settings.wg_outbound_name.clone())
        } else {
            OutboundSafetyStatus::NotConfigured
        }
    }

    /// 读取 DNS 回退配置（带 5 秒缓存）。
    fn read_cached_dns_fallback(&self, state: &mut WatchdogState, now: f64) -> Option<ClashDNSConfig> {
        const DNS_FALLBACK_CACHE_INTERVAL_SECS: f64 = 5.0;
        let fallback = state.dns_fallback.clone()?;
        if let Some(last_read) = state.last_dns_fallback_read_at {
            if now - last_read < DNS_FALLBACK_CACHE_INTERVAL_SECS {
                return state.cached_dns_fallback.clone();
            }
        }
        let fresh = fallback(state.settings.access_mode);
        state.cached_dns_fallback = fresh.clone();
        state.last_dns_fallback_read_at = Some(now);
        fresh
    }
}

impl WatchdogService {
    /// 读取规则列表与规则集并校验。返回 `(是否有效, 问题列表)`。
    ///
    /// 任一步读取失败都会使规则判定为无效，并把失败原因写入问题列表。
    fn validate_rules(&self, state: &WatchdogState) -> (bool, Vec<String>) {
        let Some(probes) = state.probes.as_ref() else {
            return (false, vec![String::from("读取 Clash 规则列表失败：没有可用的 Clash 客户端")]);
        };
        let mut rules_valid = true;
        let mut rule_issues: Vec<String> = Vec::new();
        let settings = &state.settings;

        match probes.get_rules() {
            Ok(rules) => {
                let order = self.deps.rule_validation.validate_rule_order(
                    &rules.rules,
                    &settings.block_rule_provider_name,
                    &settings.rule_provider_name,
                    &settings.wg_outbound_name,
                    settings.allow_lan,
                );
                if !order.is_valid {
                    rules_valid = false;
                    rule_issues.extend(order.issues.iter().cloned());
                }
            }
            Err(error) => {
                rules_valid = false;
                rule_issues.push(format!("读取 Clash 规则列表失败：{error}"));
            }
        }

        match probes.get_rule_providers() {
            Ok(providers) => {
                let block_provider = providers.providers.get(&settings.block_rule_provider_name);
                if block_provider.is_none() {
                    rules_valid = false;
                    rule_issues.push(format!("缺少阻断规则集 provider：{}", settings.block_rule_provider_name));
                }
                let managed_provider = providers.providers.get(&settings.rule_provider_name);
                if managed_provider.is_none() {
                    rules_valid = false;
                    rule_issues.push(format!("缺少围栏规则集 provider：{}", settings.rule_provider_name));
                }
                if settings.master_enabled {
                    if let Some(managed) = managed_provider {
                        if let Some(actual) = managed.rule_count {
                            if state.expected_managed_rule_count > 0
                                && (actual as usize) < state.expected_managed_rule_count
                            {
                                rules_valid = false;
                                rule_issues.push(format!(
                                    "围栏规则集 {} 规则数不足（当前 {actual}，预期至少 {}）",
                                    settings.rule_provider_name, state.expected_managed_rule_count
                                ));
                            }
                        }
                    }
                    if settings.block_all_managed || state.line_down_blocked {
                        if let Some(block) = block_provider {
                            if let Some(actual) = block.rule_count {
                                if state.expected_block_rule_count > 0
                                    && (actual as usize) < state.expected_block_rule_count
                                {
                                    rules_valid = false;
                                    rule_issues.push(format!(
                                        "阻断规则集 {} 规则数不足（当前 {actual}，预期至少 {}）",
                                        settings.block_rule_provider_name, state.expected_block_rule_count
                                    ));
                                }
                            }
                        }
                    }
                }
            }
            Err(error) => {
                rules_valid = false;
                rule_issues.push(format!("读取 Clash 规则集 provider 失败：{error}"));
            }
        }

        (rules_valid, rule_issues)
    }

    /// 解析出站合规状态，并维护代理列表快照。
    ///
    /// 代理列表读取失败时：尚未配置专属出站则保持「未配置」；重载窗口内或仅单次失败、且上次
    /// 状态为合规时，保留上次状态（避免误触发线路阻断）；否则降级为「缺失」。
    fn resolve_outbound_safety(&self, state: &mut WatchdogState, in_reload_suppression: bool) -> OutboundSafetyStatus {
        let fallback = Self::unconfigured_or_missing_outbound(&state.settings);
        let Some(probes) = state.probes.clone() else {
            return fallback;
        };
        match probes.get_proxies() {
            Ok(proxies) => {
                state.consecutive_proxies_fetch_failures = 0;
                let safety = self
                    .deps
                    .rule_validation
                    .validate_outbound_safety(&state.settings.wg_outbound_name, &proxies);
                if proxies != state.last_proxies {
                    state.last_proxies = proxies.clone();
                    state.pending_proxies_snapshot = Some(proxies);
                }
                safety
            }
            Err(_) => {
                state.consecutive_proxies_fetch_failures += 1;
                if !state.settings.has_configured_outbound() {
                    OutboundSafetyStatus::NotConfigured
                } else if (in_reload_suppression || state.consecutive_proxies_fetch_failures < CORE_DOWN_FAILURE_THRESHOLD)
                    && state.health.outbound_safety.is_valid()
                {
                    state.health.outbound_safety.clone()
                } else {
                    OutboundSafetyStatus::Missing(state.settings.wg_outbound_name.clone())
                }
            }
        }
    }
}

impl WatchdogService {
    /// K5 出站合规状态机：不合规时阻断线路并关闭存量连接，恢复合规后自动解除。
    fn update_line_down_block_state(
        &self,
        state: &mut WatchdogState,
        outbound_safety: &OutboundSafetyStatus,
        in_reload_suppression: bool,
    ) {
        // 未启用总开关、已手动关闭专线、或尚未配置专属出站时，不执行出站阻断
        if !state.settings.master_enabled
            || state.settings.block_all_managed
            || !state.settings.has_configured_outbound()
        {
            if state.line_down_blocked {
                state.line_down_blocked = false;
                state.line_down_reason = None;
                self.deps.events.block_state_changed(false, None);
            }
            state.active_alert_flags.remove(&AlertType::OutboundFallback);
            return;
        }

        let should_block = !outbound_safety.is_valid();
        if !should_block {
            state.active_alert_flags.remove(&AlertType::OutboundFallback);
            if state.line_down_blocked {
                state.line_down_blocked = false;
                state.line_down_reason = None;
                self.deps.events.block_state_changed(false, None);
            }
            return;
        }

        // 策略组与内建伪出站属于明确的不安全出站，重载窗口内也必须立即阻断
        let is_explicitly_unsafe = matches!(
            outbound_safety,
            OutboundSafetyStatus::StrategyGroup { .. } | OutboundSafetyStatus::BuiltInNonProxy { .. }
        );
        if in_reload_suppression && !state.line_down_blocked && !is_explicitly_unsafe {
            return;
        }

        let reason = outbound_safety.summary();
        let transitioned = !state.line_down_blocked || state.line_down_reason.as_deref() != Some(reason.as_str());
        state.line_down_blocked = true;
        state.line_down_reason = Some(reason.clone());

        if transitioned {
            self.emit_alert_once(state, AlertType::OutboundFallback, &reason);
            if let Some(probes) = state.probes.clone() {
                let _ = probes.close_all_connections();
            }
            self.deps.events.block_state_changed(true, Some(&reason));
        }
    }

    /// 对合规的独立代理叶子出站测延迟，按顺序尝试配置的测试地址，第一个成功即返回。
    /// 全部失败时返回最后一次的错误描述。
    fn probe_outbound_delay(
        &self,
        state: &mut WatchdogState,
        outbound_safety: &OutboundSafetyStatus,
        in_reload_suppression: bool,
        now: f64,
        force_delay_probe: bool,
    ) -> (Option<i64>, Option<String>) {
        if !outbound_safety.is_valid() || !state.settings.has_configured_outbound() {
            return (None, None);
        }
        if in_reload_suppression {
            // 重载窗口内完全抑制延迟探测，沿用上次的结果
            return (state.health.outbound_delay_ms, state.health.outbound_delay_error.clone());
        }
        let should_probe = force_delay_probe
            || state.last_delay_probe_at.is_none()
            || now - state.last_delay_probe_at.unwrap_or(now) >= self.config.delay_probe_interval_secs;
        if !should_probe {
            return (state.health.outbound_delay_ms, state.health.outbound_delay_error.clone());
        }
        state.last_delay_probe_at = Some(now);

        let Some(probes) = state.probes.clone() else {
            return (None, Some(String::from("没有可用的 Clash 客户端")));
        };
        let mut last_error: Option<String> = None;
        for test_url in &self.config.delay_test_urls {
            match probes.measure_proxy_delay(&state.settings.wg_outbound_name, test_url, self.config.delay_timeout_ms) {
                // 独立代理叶子测速超时只记录告警，绝不设置线路阻断
                Ok(delay) => return (Some(delay), None),
                Err(error) => last_error = Some(error.to_string()),
            }
        }
        (None, Some(last_error.unwrap_or_else(|| String::from("测速超时"))))
    }

    /// 边沿触发告警：某类告警条件成立且尚未发出时发出一次，条件消失时复位。
    fn emit_transition_alerts(&self, state: &mut WatchdogState, status: &HealthStatus, in_reload_suppression: bool) {
        let effective_tun_active = status.tun_interface_active && status.tun_config_enabled;
        if state.settings.master_enabled {
            if !effective_tun_active {
                let detail = if !status.tun_config_enabled {
                    "当前 Clash 客户端未开启 TUN 模式（tun.enable=false）"
                } else {
                    "未检测到活跃的 VPN TUN 网卡（tun.enable=true）"
                };
                self.emit_alert_once(state, AlertType::TunOff, detail);
            } else {
                state.active_alert_flags.remove(&AlertType::TunOff);
            }

            if effective_tun_active && (!status.rules_valid || !status.is_rule_mode()) {
                if !in_reload_suppression {
                    let detail = if status.rule_validation_issues.is_empty() {
                        format!("Clash 当前模式为 {}", status.mode)
                    } else {
                        status.rule_validation_issues.join("；")
                    };
                    self.emit_alert_once(state, AlertType::RuleMissing, &detail);
                }
            } else {
                state.active_alert_flags.remove(&AlertType::RuleMissing);
            }
        } else {
            state.active_alert_flags.remove(&AlertType::TunOff);
            state.active_alert_flags.remove(&AlertType::RuleMissing);
        }

        if status.ipv6_enabled || status.dns_ipv6_enabled {
            self.emit_alert_once(state, AlertType::Ipv6Enabled, "Clash 或 DNS 仍启用 IPv6，存在泄漏风险");
        } else {
            state.active_alert_flags.remove(&AlertType::Ipv6Enabled);
        }

        if !status.dns_respect_rules {
            self.emit_alert_once(state, AlertType::DnsLeakRisk, "Clash DNS 未启用 respect-rules");
        } else {
            state.active_alert_flags.remove(&AlertType::DnsLeakRisk);
        }
    }

    /// 发出一次告警：同一类告警持续期间不重复发出。
    fn emit_alert_once(&self, state: &mut WatchdogState, alert_type: AlertType, detail: &str) {
        if state.active_alert_flags.contains(&alert_type) {
            return;
        }
        state.active_alert_flags.insert(alert_type);
        self.deps.events.alert(alert_type, detail);
    }

    /// 自愈触发：VPN 已开但规则未生效或非 Rule 模式时，按冷却时长限频地请求调用方修复。
    fn maybe_request_auto_heal(
        &self,
        state: &mut WatchdogState,
        health: &HealthStatus,
        in_reload_suppression: bool,
        now: f64,
    ) {
        let effective_tun_active = health.tun_interface_active && health.tun_config_enabled;
        if !state.settings.master_enabled
            || !health.core_reachable
            || !effective_tun_active
            || (health.rules_valid && health.is_rule_mode())
            || in_reload_suppression
        {
            return;
        }
        let can_trigger_heal = state.last_auto_heal_at.is_none()
            || now - state.last_auto_heal_at.unwrap_or(now) >= self.config.auto_heal_cooldown_secs;
        if !can_trigger_heal {
            return;
        }
        state.last_auto_heal_at = Some(now);

        let mut reasons: Vec<String> = Vec::new();
        if !health.is_rule_mode() {
            let mode = if health.mode.is_empty() { "未知" } else { &health.mode };
            reasons.push(format!("Clash 当前模式为 {mode}（非 Rule 模式）"));
        }
        if !health.rules_valid {
            reasons.extend(health.rule_validation_issues.iter().cloned());
        }
        self.deps.events.auto_heal_needed(&reasons);
    }
}

impl WatchdogService {
    /// 检测用户是否已切换到另一个受支持的 Clash 客户端（FlClash ↔ Clash Verge Rev）。
    ///
    /// 仅当当前模式为 FlClash 或 Clash Verge、且恰好有另一个受支持客户端在运行时才建议切换。
    /// `current_client_inactive` 为真时（当前客户端 TUN 关闭或控制口不可达），即使旧客户端仍在
    /// 后台存活也会切换到唯一的另一运行客户端。
    pub fn detect_active_client_switch(
        current_mode: AccessMode,
        core_processes: &[CoreProcessInfo],
        current_client_inactive: bool,
    ) -> Option<AccessMode> {
        if current_mode != AccessMode::FlClashController && current_mode != AccessMode::VergeController {
            return None;
        }

        let mut running_modes: std::collections::HashSet<AccessMode> = std::collections::HashSet::new();
        for process in core_processes {
            match process.client_kind {
                crate::watchdog::core_process_monitor::ClashCoreClientKind::FlClash => {
                    running_modes.insert(AccessMode::FlClashController);
                }
                crate::watchdog::core_process_monitor::ClashCoreClientKind::ClashVerge => {
                    running_modes.insert(AccessMode::VergeController);
                }
                // 通用 mihomo 与内置守护内核不作为切换候选
                crate::watchdog::core_process_monitor::ClashCoreClientKind::Mihomo
                | crate::watchdog::core_process_monitor::ClashCoreClientKind::RouteGuardEmbedded => {}
            }
        }

        if !current_client_inactive && running_modes.contains(&current_mode) {
            return None;
        }

        let other_modes: Vec<AccessMode> = running_modes.into_iter().filter(|mode| *mode != current_mode).collect();
        if other_modes.len() != 1 {
            return None;
        }
        Some(other_modes[0])
    }

    /// 检测到客户端切换时通知调用方（同一目标模式按冷却时长限频）。
    fn notify_running_client_switch_if_needed(&self, state: &mut WatchdogState, now: f64) {
        let effectively_armed = state.armed || state.settings.has_configured_outbound();
        let current_client_inactive = if effectively_armed {
            !state.health.core_reachable || !state.health.tun_config_enabled
        } else {
            !state.health.tun_interface_active
        };
        let Some(detected_mode) = Self::detect_active_client_switch(
            state.settings.access_mode,
            &state.last_external_core_processes,
            current_client_inactive,
        ) else {
            return;
        };

        if let Some(last_mode) = state.last_switch_notified_mode {
            if last_mode == detected_mode {
                if let Some(last_at) = state.last_switch_notification_at {
                    if now - last_at < self.config.client_switch_notification_cooldown_secs {
                        return;
                    }
                }
            }
        }

        state.last_switch_notified_mode = Some(detected_mode);
        state.last_switch_notification_at = Some(now);
        self.deps.events.running_client_switch_detected(detected_mode);
    }
}
