//! 共享领域模型。
//!
//! 移植自 `Sources/RouteGuardCore/Models/Models.swift` 与
//! `Sources/RouteGuardCore/Clash/ClashModels.swift`。JSON 字段名与 Swift 版一致
//! （Clash API 响应模型必须与 mihomo 的字段名对齐）。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Paths & Constants
// ---------------------------------------------------------------------------

/// 对应 Swift `RouteGuardPaths` 中的常量部分（macOS 路径常量不移植）。
pub mod paths {
    /// 对应 Swift `RouteGuardPaths.bundleIdentifier`。
    pub const BUNDLE_IDENTIFIER: &str = "com.routeguard.app";
    /// 对应 Swift `RouteGuardPaths.productDisplayName`。
    pub const PRODUCT_DISPLAY_NAME: &str = "RouteFence";
    /// 对应 Swift `RouteGuardPaths.productChineseName`。
    pub const PRODUCT_CHINESE_NAME: &str = "线路围栏";
    /// 对应 Swift `RouteGuardPaths.daemonBinaryVersion`，与 Cargo 工作区版本一致。
    pub const DAEMON_BINARY_VERSION: &str = "0.2.0";
}

// ---------------------------------------------------------------------------
// Access Mode & Core Down Action
// ---------------------------------------------------------------------------

/// 访问模式（对应 Swift `AccessMode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AccessMode {
    #[serde(rename = "flclash_controller")]
    FlClashController,
    #[serde(rename = "verge_controller")]
    VergeController,
    #[serde(rename = "standalone_core")]
    StandaloneCore,
}

impl AccessMode {
    pub const ALL: [AccessMode; 3] = [
        AccessMode::FlClashController,
        AccessMode::VergeController,
        AccessMode::StandaloneCore,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            AccessMode::FlClashController => "FlClash 控制接口",
            AccessMode::VergeController => "Clash Verge Rev 控制接口",
            AccessMode::StandaloneCore => "独立 Mihomo 内核（预留）",
        }
    }

    pub fn is_implemented(self) -> bool {
        self != AccessMode::StandaloneCore
    }
}

/// 保护失效处理策略（对应 Swift `CoreDownAction`）。
///
/// 与 Swift 版一致：解码时除 `disconnect_only` 外的任何值（含旧值 `quit` / `freeze`）
/// 都迁移为 `BlockNetwork`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize)]
pub enum CoreDownAction {
    #[default]
    #[serde(rename = "block_network")]
    BlockNetwork,
    #[serde(rename = "disconnect_only")]
    DisconnectOnly,
}

impl CoreDownAction {
    pub const ALL: [CoreDownAction; 2] = [CoreDownAction::BlockNetwork, CoreDownAction::DisconnectOnly];

    pub fn display_name(self) -> &'static str {
        match self {
            CoreDownAction::BlockNetwork => "守护断网保护（推荐）",
            CoreDownAction::DisconnectOnly => "仅断开连接（保护较弱）",
        }
    }
}

impl<'de> Deserialize<'de> for CoreDownAction {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        match raw.as_str() {
            "disconnect_only" => Ok(CoreDownAction::DisconnectOnly),
            _ => Ok(CoreDownAction::BlockNetwork),
        }
    }
}

// ---------------------------------------------------------------------------
// Managed App (围栏内应用)
// ---------------------------------------------------------------------------

/// 围栏内应用（对应 Swift `ManagedApp`）。
///
/// Windows 版没有 `.app` bundle，字段按 Windows 语义改名：
/// - `bundleID`   → `app_id`
/// - `bundlePath` → `exe_path`（应用主可执行文件路径或其安装目录）
///
/// 持久化约定（与 Swift 的 `managed_apps` 表一致，供 storage 任务使用）：列为
/// `id, name, bundle_id, bundle_path, extra_paths, enabled, block_network, created_at`，
/// 其中 `extra_paths` 存 JSON 字符串数组，`created_at` 存 Unix 秒。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ManagedApp {
    pub id: String,
    pub name: String,
    /// 原 `bundleID`（数据库列名仍为 `bundle_id`）。
    pub app_id: String,
    /// 原 `bundlePath`（数据库列名仍为 `bundle_path`）：主可执行文件路径或应用目录。
    pub exe_path: String,
    pub extra_paths: Vec<String>,
    pub enabled: bool,
    pub block_network: bool,
    /// Unix 秒（对应 Swift `createdAt: Date`；SQLite 以 `REAL` 秒存储）。
    pub created_at: i64,
}

impl ManagedApp {
    /// 对应 Swift `ManagedApp(...)` 构造：规范化 `exe_path` 与 `extra_paths`。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        app_id: impl Into<String>,
        exe_path: impl Into<String>,
        extra_paths: Vec<String>,
        enabled: bool,
        block_network: bool,
        created_at: i64,
    ) -> Self {
        use crate::rules::app_path_matcher::AppPathMatcher;
        let exe_path: String = exe_path.into();
        let extra_paths = extra_paths
            .into_iter()
            .map(|p| AppPathMatcher::normalize_path(&p))
            .filter(|p| !p.is_empty())
            .collect();
        Self {
            id: id.into(),
            name: name.into(),
            app_id: app_id.into(),
            exe_path: AppPathMatcher::normalize_path(&exe_path),
            extra_paths,
            enabled,
            block_network,
            created_at,
        }
    }

    /// 对应 Swift `allMatchPaths`：`exe_path` 加上去重后的 `extra_paths`。
    pub fn all_match_paths(&self) -> Vec<String> {
        let mut result = vec![self.exe_path.clone()];
        for path in &self.extra_paths {
            if !path.is_empty() && !result.iter().any(|r| r == path) {
                result.push(path.clone());
            }
        }
        result
    }
}

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

/// 核心设置（对应 Swift `AppSettings`；`clashSecret` 不落盘到 SQLite，由客户端配置动态读取）。
///
/// Swift 版把本结构整体作为 JSON 文本存入 SQLite `settings` 表，因此 JSON 键名必须与 Swift
/// 版逐字一致（`accessMode`、`clashAPIURL`、`onCoreDown` 等），否则无法读取既有数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppSettings {
    #[serde(rename = "accessMode")]
    pub access_mode: AccessMode,
    #[serde(rename = "clashAPIURL")]
    pub clash_api_url: String,
    #[serde(rename = "ruleProviderName")]
    pub rule_provider_name: String,
    #[serde(rename = "ruleProviderPath")]
    pub rule_provider_path: String,
    #[serde(rename = "blockRuleProviderName")]
    pub block_rule_provider_name: String,
    #[serde(rename = "blockRuleProviderPath")]
    pub block_rule_provider_path: String,
    #[serde(rename = "wgOutboundName")]
    pub wg_outbound_name: String,
    #[serde(rename = "expectedEgressIP")]
    pub expected_egress_ip: String,
    #[serde(rename = "onCoreDown")]
    pub on_core_down: CoreDownAction,
    #[serde(rename = "allowLAN")]
    pub allow_lan: bool,
    #[serde(rename = "masterEnabled")]
    pub master_enabled: bool,
    #[serde(rename = "blockAllManaged")]
    pub block_all_managed: bool,
    #[serde(rename = "launchAtLogin")]
    pub launch_at_login: bool,
    #[serde(rename = "onboardingCompleted")]
    pub onboarding_completed: bool,
    /// v1.5：是否智能跟随 Clash 当前活跃的独立代理叶子节点（默认开启；绝不跟随 DIRECT/REJECT）。
    #[serde(rename = "autoFollowActiveNode")]
    pub auto_follow_active_node: bool,
    /// v1.5：按客户端模式（`AccessMode` 的序列化值）记忆上次合规代理叶子出站名。
    #[serde(rename = "outboundByClient")]
    pub outbound_by_client: BTreeMap<String, String>,
}

impl Default for AppSettings {
    /// 对应 Swift `AppSettings()` 默认构造与 `decodeIfPresent` 的缺省值。
    fn default() -> Self {
        Self {
            access_mode: AccessMode::FlClashController,
            clash_api_url: String::from("http://127.0.0.1:9090"),
            rule_provider_name: String::from("managed-apps"),
            rule_provider_path: String::new(),
            block_rule_provider_name: String::from("managed-apps-block"),
            block_rule_provider_path: String::new(),
            wg_outbound_name: String::new(),
            expected_egress_ip: String::new(),
            on_core_down: CoreDownAction::BlockNetwork,
            allow_lan: false,
            master_enabled: true,
            block_all_managed: false,
            launch_at_login: false,
            onboarding_completed: false,
            auto_follow_active_node: true,
            outbound_by_client: BTreeMap::new(),
        }
    }
}

impl AppSettings {
    /// 专属线路开关（`lineEnabled = !blockAllManaged`）。
    pub fn line_enabled(&self) -> bool {
        !self.block_all_managed
    }

    /// 对应 Swift `lineEnabled` 的 setter。
    pub fn set_line_enabled(&mut self, value: bool) {
        self.block_all_managed = !value;
    }

    pub fn has_configured_outbound(&self) -> bool {
        !self.wg_outbound_name.trim().is_empty()
    }
}

// ---------------------------------------------------------------------------
// Traffic & Alerts
// ---------------------------------------------------------------------------

/// 统计时间范围（对应 Swift `StatsRange`，rawValue 为中文）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum StatsRange {
    #[serde(rename = "今日")]
    Today,
    #[serde(rename = "近 7 天")]
    Last7Days,
    #[serde(rename = "近 30 天")]
    Last30Days,
}

impl StatsRange {
    pub const ALL: [StatsRange; 3] = [StatsRange::Today, StatsRange::Last7Days, StatsRange::Last30Days];

    pub fn day_count(self) -> i64 {
        match self {
            StatsRange::Today => 1,
            StatsRange::Last7Days => 7,
            StatsRange::Last30Days => 30,
        }
    }
}

/// 小时级流量桶（对应 Swift `TrafficBucket`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficBucket {
    pub app_id: String,
    pub hour_timestamp: i64,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub conn_count: i64,
    pub via_wg_up: i64,
    pub via_wg_down: i64,
    pub off_route_conn: i64,
}

impl TrafficBucket {
    pub fn total_bytes(&self) -> i64 {
        self.up_bytes + self.down_bytes
    }
}

/// 日级流量桶（对应 Swift `TrafficDailyBucket`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficDailyBucket {
    pub app_id: String,
    pub day: String,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub conn_count: i64,
    pub via_wg_up: i64,
    pub via_wg_down: i64,
    pub off_route_conn: i64,
}

impl TrafficDailyBucket {
    pub fn total_bytes(&self) -> i64 {
        self.up_bytes + self.down_bytes
    }
}

/// 主机流量统计（对应 Swift `HostStat`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostStat {
    pub app_id: String,
    pub day: String,
    pub host: String,
    pub up_bytes: i64,
    pub down_bytes: i64,
}

impl HostStat {
    /// 对应 Swift 的计算属性 `id`。
    pub fn id(&self) -> String {
        format!("{}|{}|{}", self.app_id, self.day, self.host)
    }

    pub fn total_bytes(&self) -> i64 {
        self.up_bytes + self.down_bytes
    }
}

/// 流量汇总（对应 Swift `TrafficSummary`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSummary {
    pub app_id: Option<String>,
    pub up_bytes: i64,
    pub down_bytes: i64,
    pub conn_count: i64,
    pub via_wg_up: i64,
    pub via_wg_down: i64,
    pub off_route_conn: i64,
}

impl TrafficSummary {
    pub fn total_bytes(&self) -> i64 {
        self.up_bytes + self.down_bytes
    }
}

/// 告警类型（对应 Swift `AlertType`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AlertType {
    #[serde(rename = "off_route")]
    OffRoute,
    #[serde(rename = "core_down")]
    CoreDown,
    #[serde(rename = "rule_missing")]
    RuleMissing,
    #[serde(rename = "tun_off")]
    TunOff,
    #[serde(rename = "egress_mismatch")]
    EgressMismatch,
    #[serde(rename = "bypass_suspected")]
    BypassSuspected,
    #[serde(rename = "outbound_fallback")]
    OutboundFallback,
    #[serde(rename = "ipv6_enabled")]
    Ipv6Enabled,
    #[serde(rename = "dns_leak_risk")]
    DnsLeakRisk,
}

impl AlertType {
    pub const ALL: [AlertType; 9] = [
        AlertType::OffRoute,
        AlertType::CoreDown,
        AlertType::RuleMissing,
        AlertType::TunOff,
        AlertType::EgressMismatch,
        AlertType::BypassSuspected,
        AlertType::OutboundFallback,
        AlertType::Ipv6Enabled,
        AlertType::DnsLeakRisk,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            AlertType::OffRoute => "出站偏离",
            AlertType::CoreDown => "内核失联",
            AlertType::RuleMissing => "规则缺失",
            AlertType::TunOff => "TUN 未启用",
            AlertType::EgressMismatch => "出口 IP 不符",
            AlertType::BypassSuspected => "疑似旁路直连",
            AlertType::OutboundFallback => "出站存在回退风险",
            AlertType::Ipv6Enabled => "IPv6 未关闭",
            AlertType::DnsLeakRisk => "DNS 泄漏风险",
        }
    }
}

/// 告警记录（对应 Swift `AlertRecord`；`timestamp` 为 Unix 秒）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: i64,
    /// Unix 秒（Swift 版 SQLite 中以 `REAL` 秒存储）。
    pub timestamp: i64,
    pub app_id: Option<String>,
    #[serde(rename = "type")]
    pub alert_type: AlertType,
    pub detail: String,
}

// ---------------------------------------------------------------------------
// Protection, Health & Verification
// ---------------------------------------------------------------------------

/// 围栏化应用状态徽章（对应 Swift `AppProtectionBadge`，M3.8：无「已冻结」）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AppProtectionBadge {
    #[serde(rename = "专线通行")]
    Routed,
    #[serde(rename = "围栏封闭")]
    FencedBlocked,
    #[serde(rename = "已移出围栏")]
    OutsideFence,
    #[serde(rename = "线路异常")]
    LineAnomaly,
}

/// 出站节点合规性校验（K5 / v1.4：允许任意非策略组、非内建伪出站的独立代理叶子节点）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutboundSafetyStatus {
    ValidProxyLeaf,
    NotConfigured,
    Missing(String),
    StrategyGroup { name: String, type_: String },
    BuiltInNonProxy { name: String, type_: String },
}

impl OutboundSafetyStatus {
    pub fn is_valid(&self) -> bool {
        matches!(self, OutboundSafetyStatus::ValidProxyLeaf)
    }

    pub fn summary(&self) -> String {
        match self {
            OutboundSafetyStatus::ValidProxyLeaf => String::from("独立代理叶子节点（合规）"),
            OutboundSafetyStatus::NotConfigured => String::from("尚未指定专属代理出站"),
            OutboundSafetyStatus::Missing(name) => format!("找不到出站节点：{name}"),
            OutboundSafetyStatus::StrategyGroup { name, type_ } => {
                format!("出站 {name} 为可回退策略组（{type_}），禁止使用")
            }
            OutboundSafetyStatus::BuiltInNonProxy { name, type_ } => {
                format!("出站 {name} 为内建直连/阻断节点（{type_}），禁止使用")
            }
        }
    }
}

/// 规则顺序校验结果（对应 Swift `RuleOrderValidation`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuleOrderValidation {
    pub is_valid: bool,
    pub block_rule_index: Option<usize>,
    pub managed_rule_index: Option<usize>,
    pub issues: Vec<String>,
}

/// 健康状态（对应 Swift `HealthStatus`；`checkedAt` 为 Unix 秒）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthStatus {
    pub core_reachable: bool,
    pub tun_config_enabled: bool,
    pub tun_interface_active: bool,
    pub tun_addresses: Vec<String>,
    pub mode: String,
    pub rules_valid: bool,
    pub rule_validation_issues: Vec<String>,
    pub ipv6_enabled: bool,
    pub dns_respect_rules: bool,
    pub dns_ipv6_enabled: bool,
    pub find_process_mode: String,
    pub outbound_safety: OutboundSafetyStatus,
    pub outbound_delay_ms: Option<i64>,
    pub outbound_delay_error: Option<String>,
    /// Unix 秒。
    pub checked_at: i64,
}

impl Default for HealthStatus {
    /// 对应 Swift `HealthStatus()` 默认构造。
    fn default() -> Self {
        Self {
            core_reachable: false,
            tun_config_enabled: false,
            tun_interface_active: false,
            tun_addresses: Vec::new(),
            mode: String::new(),
            rules_valid: false,
            rule_validation_issues: Vec::new(),
            ipv6_enabled: false,
            dns_respect_rules: false,
            dns_ipv6_enabled: false,
            find_process_mode: String::new(),
            outbound_safety: OutboundSafetyStatus::NotConfigured,
            outbound_delay_ms: None,
            outbound_delay_error: None,
            checked_at: 0,
        }
    }
}

impl HealthStatus {
    pub fn is_rule_mode(&self) -> bool {
        self.mode.to_lowercase() == "rule"
    }

    pub fn is_effective_tun_active(&self) -> bool {
        self.tun_interface_active && (!self.core_reachable || self.tun_config_enabled)
    }

    pub fn is_vpn_active(&self) -> bool {
        self.core_reachable && self.tun_config_enabled && self.tun_interface_active
    }

    pub fn is_fully_protected(&self) -> bool {
        self.core_reachable
            && self.tun_config_enabled
            && self.tun_interface_active
            && self.is_rule_mode()
            && self.rules_valid
            && self.outbound_safety.is_valid()
    }
}

/// 保护状态（对应 Swift `ProtectionState`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectionState {
    Normal,
    Paused,
    LineManuallyClosed,
    LineDownBlocked { reason: String },
    VpnOfflineGuardianBlocking { summary: String },
    VpnActiveRulesInvalid {
        reasons: Vec<String>,
        guardian_blocking: bool,
    },
    ProtectionFailed { reasons: Vec<String> },
}

/// 状态灯颜色（对应 Swift `StatusLightColor`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusLightColor {
    Green,
    Purple,
    Yellow,
    Red,
}

/// 实时连接（对应 Swift `LiveConnection`；`start` 为 RFC 3339 字符串，保持 mihomo 原样）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveConnection {
    pub id: String,
    pub app_id: Option<String>,
    pub host: String,
    pub destination_ip: String,
    pub destination_port: String,
    pub network: String,
    pub process_path: String,
    pub process_name: String,
    pub chains: Vec<String>,
    pub terminal_outbound: String,
    pub upload_bytes: i64,
    pub download_bytes: i64,
    pub rule: String,
    pub is_off_route: bool,
    pub start: Option<String>,
}

/// 出口 IP 探测结果（对应 Swift `EgressProbeResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressProbeResult {
    pub ip: Option<String>,
    pub endpoint: String,
    pub matches_expected: bool,
    pub latency_ms: i64,
    pub error: Option<String>,
    /// Unix 秒。
    pub checked_at: i64,
}

/// 疑似旁路直连发现（对应 Swift `BypassFinding`）。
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

// ---------------------------------------------------------------------------
// Clash REST / UDS Payloads（移植自 ClashModels.swift）
// ---------------------------------------------------------------------------

/// 对应 Swift `ClashTUNConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashTUNConfig {
    pub enable: Option<bool>,
    pub stack: Option<String>,
    #[serde(rename = "auto-route")]
    pub auto_route: Option<bool>,
    #[serde(rename = "dns-hijack")]
    pub dns_hijack: Option<Vec<String>>,
}

/// 对应 Swift `ClashDNSConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashDNSConfig {
    pub enable: Option<bool>,
    pub ipv6: Option<bool>,
    #[serde(rename = "respect-rules")]
    pub respect_rules: Option<bool>,
    #[serde(rename = "enhanced-mode")]
    pub enhanced_mode: Option<String>,
    #[serde(rename = "fake-ip-range")]
    pub fake_ip_range: Option<String>,
    #[serde(rename = "proxy-server-nameserver")]
    pub proxy_server_nameserver: Option<Vec<String>>,
    pub nameserver: Option<Vec<String>>,
}

/// 对应 Swift `ClashConfig`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClashConfig {
    pub mode: Option<String>,
    pub ipv6: Option<bool>,
    #[serde(rename = "find-process-mode")]
    pub find_process_mode: Option<String>,
    #[serde(rename = "allow-lan")]
    pub allow_lan: Option<bool>,
    pub tun: Option<ClashTUNConfig>,
    pub dns: Option<ClashDNSConfig>,
}

/// 对应 Swift `ClashRule`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRule {
    #[serde(rename = "type")]
    pub rule_type: String,
    pub payload: String,
    pub proxy: String,
    pub size: Option<i64>,
}

/// 对应 Swift `ClashRulesResponse`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRulesResponse {
    pub rules: Vec<ClashRule>,
}

/// 对应 Swift `ClashRuleProvider`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRuleProvider {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub provider_type: Option<String>,
    #[serde(rename = "vehicleType")]
    pub vehicle_type: Option<String>,
    pub behavior: Option<String>,
    #[serde(rename = "ruleCount")]
    pub rule_count: Option<i64>,
    #[serde(rename = "updatedAt")]
    pub updated_at: Option<String>,
}

/// 对应 Swift `ClashRuleProvidersResponse`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashRuleProvidersResponse {
    pub providers: BTreeMap<String, ClashRuleProvider>,
}

/// 对应 Swift `ClashProxyInfo`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    pub now: Option<String>,
    pub all: Option<Vec<String>>,
    pub udp: Option<bool>,
}

impl ClashProxyInfo {
    /// 策略组类型（与 Swift 版清单一致）。
    pub const STRATEGY_GROUP_TYPES: [&'static str; 7] = [
        "selector",
        "fallback",
        "urltest",
        "url-test",
        "loadbalance",
        "load-balance",
        "relay",
    ];

    /// Clash / Mihomo 内建直连、放行或阻断伪出站类型（禁止作为专属代理线路）。
    pub const BUILT_IN_NON_PROXY_TYPES: [&'static str; 8] = [
        "direct",
        "reject",
        "rejectdrop",
        "reject-drop",
        "pass",
        "passrule",
        "pass-rule",
        "compatible",
    ];

    pub const BUILT_IN_NON_PROXY_NAMES: [&'static str; 6] = [
        "DIRECT",
        "REJECT",
        "REJECT-DROP",
        "PASS",
        "PASS-RULE",
        "COMPATIBLE",
    ];

    pub fn is_strategy_group_type(proxy_type: &str) -> bool {
        let normalized = proxy_type.trim().to_lowercase();
        Self::STRATEGY_GROUP_TYPES.contains(&normalized.as_str())
    }

    pub fn is_built_in_non_proxy_type(proxy_type: &str) -> bool {
        let normalized = proxy_type.trim().to_lowercase();
        Self::BUILT_IN_NON_PROXY_TYPES.contains(&normalized.as_str())
    }

    pub fn is_wireguard_leaf_type(proxy_type: &str) -> bool {
        proxy_type.trim().to_lowercase() == "wireguard"
    }

    pub fn is_strategy_group(&self) -> bool {
        Self::is_strategy_group_type(&self.proxy_type)
            || self.all.as_ref().is_some_and(|all| !all.is_empty())
    }

    pub fn is_built_in_non_proxy(&self) -> bool {
        Self::is_built_in_non_proxy_type(&self.proxy_type)
            || Self::BUILT_IN_NON_PROXY_NAMES.contains(&self.name.trim().to_uppercase().as_str())
    }

    /// 任意非策略组、非内建伪出站的真实独立代理叶子节点（支持 WireGuard / VLESS / VMess / SS /
    /// Trojan / Hysteria2 / TUIC / SOCKS5 等）。
    pub fn is_selectable_proxy_leaf(&self) -> bool {
        !self.is_strategy_group()
            && !self.is_built_in_non_proxy()
            && !self.proxy_type.trim().is_empty()
    }

    pub fn is_wireguard_leaf(&self) -> bool {
        !self.is_strategy_group() && Self::is_wireguard_leaf_type(&self.proxy_type)
    }
}

/// 对应 Swift `ClashProxiesResponse`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxiesResponse {
    pub proxies: BTreeMap<String, ClashProxyInfo>,
}

/// 对应 Swift `ClashProxyProvider`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyProvider {
    pub name: Option<String>,
    #[serde(rename = "type")]
    pub provider_type: Option<String>,
    #[serde(rename = "vehicleType")]
    pub vehicle_type: Option<String>,
    pub proxies: Option<Vec<ClashProxyInfo>>,
}

/// 对应 Swift `ClashProxyProvidersResponse`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashProxyProvidersResponse {
    pub providers: BTreeMap<String, ClashProxyProvider>,
}

/// 对应 Swift `ClashDelayResponse`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashDelayResponse {
    pub delay: Option<i64>,
    pub message: Option<String>,
}

/// 对应 Swift `ClashConnectionMetadata`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashConnectionMetadata {
    pub network: Option<String>,
    #[serde(rename = "type")]
    pub conn_type: Option<String>,
    #[serde(rename = "sourceIP")]
    pub source_ip: Option<String>,
    #[serde(rename = "destinationIP")]
    pub destination_ip: Option<String>,
    #[serde(rename = "sourcePort")]
    pub source_port: Option<String>,
    #[serde(rename = "destinationPort")]
    pub destination_port: Option<String>,
    pub host: Option<String>,
    pub process: Option<String>,
    #[serde(rename = "processPath")]
    pub process_path: Option<String>,
}

/// 对应 Swift `ClashConnection`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashConnection {
    pub id: String,
    pub metadata: ClashConnectionMetadata,
    pub upload: i64,
    pub download: i64,
    pub start: Option<String>,
    pub chains: Vec<String>,
    pub rule: Option<String>,
    #[serde(rename = "rulePayload")]
    pub rule_payload: Option<String>,
}

impl ClashConnection {
    /// Mihomo `chains.first` 为实际终端出站。
    pub fn terminal_outbound(&self) -> &str {
        self.chains.first().map(String::as_str).unwrap_or("")
    }
}

/// 对应 Swift `ClashConnectionsSnapshot`。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClashConnectionsSnapshot {
    #[serde(rename = "downloadTotal")]
    pub download_total: Option<i64>,
    #[serde(rename = "uploadTotal")]
    pub upload_total: Option<i64>,
    pub connections: Option<Vec<ClashConnection>>,
}

/// 对应 Swift `ClashDiscoveryResult`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashDiscoveryResult {
    pub access_mode: AccessMode,
    pub api_url: String,
    pub secret: String,
    pub config_path: String,
    pub active_profile_path: Option<String>,
    pub is_service_mode: bool,
    pub detected_clients: Vec<AccessMode>,
}

impl Default for ClashDiscoveryResult {
    /// 对应 Swift 默认参数（`secret` / `activeProfilePath` / `isServiceMode` / `detectedClients`）。
    fn default() -> Self {
        Self {
            access_mode: AccessMode::FlClashController,
            api_url: String::new(),
            secret: String::new(),
            config_path: String::new(),
            active_profile_path: None,
            is_service_mode: false,
            detected_clients: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Clash API Errors & Endpoints
// ---------------------------------------------------------------------------

/// 对应 Swift `ClashAPIError`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashAPIError {
    InvalidEndpoint(String),
    NonLoopbackRejected(String),
    HttpError { status_code: u16, body: String },
    NetworkError(String),
    DecodingError(String),
    Timeout,
}

impl std::fmt::Display for ClashAPIError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidEndpoint(raw) => write!(f, "无效的 Clash 控制接口地址：{raw}"),
            Self::NonLoopbackRejected(host) => write!(f, "安全拒绝非本机回环控制地址：{host}"),
            Self::HttpError { status_code, body } => {
                write!(f, "Clash API 返回 HTTP {status_code}：{body}")
            }
            Self::NetworkError(msg) => write!(f, "Clash API 连接失败：{msg}"),
            Self::DecodingError(msg) => write!(f, "Clash API 响应解析失败：{msg}"),
            Self::Timeout => f.write_str("Clash API 请求超时"),
        }
    }
}

impl std::error::Error for ClashAPIError {}

/// 对应 Swift `ClashEndpoint`。仅允许回环地址。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClashEndpoint {
    Http { url: String },
    UnixSocket { path: String },
}

impl ClashEndpoint {
    /// 对应 Swift `rawString`。
    pub fn raw_string(&self) -> String {
        match self {
            Self::Http { url } => url.clone(),
            Self::UnixSocket { path } => format!("unix://{path}"),
        }
    }

    /// 解析并校验控制接口地址（对应 Swift `ClashEndpoint.parse`）。
    ///
    /// 安全约束：HTTP(S) 形式只接受回环主机（`127.0.0.1`、`localhost`、`::1`）。
    /// 主机名按 Swift `URL.host` 的语义解析：`[::1]` 的方括号被去掉，`127.1` /
    /// `0.0.0.0` / `localhost.` 等写法不在白名单内，一律按非回环拒绝。
    pub fn parse(raw: &str) -> Result<Self, ClashAPIError> {
        let invalid = || ClashAPIError::InvalidEndpoint(raw.to_string());
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains(['\n', '\r', '\0']) {
            return Err(invalid());
        }
        let untrusted_path = |p: &str| -> Result<Self, ClashAPIError> {
            if !p.starts_with('/') || p.contains("..") {
                return Err(invalid());
            }
            Ok(Self::UnixSocket { path: p.to_string() })
        };
        if let Some(path) = trimmed.strip_prefix("unix://") {
            return untrusted_path(path);
        }
        if trimmed.starts_with('/') {
            return untrusted_path(trimmed);
        }

        let candidate = if trimmed.contains("://") { trimmed.to_string() } else { format!("http://{trimmed}") };
        let Some((scheme, remainder)) = candidate.split_once("://") else {
            return Err(invalid());
        };
        let scheme = scheme.to_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(invalid());
        }

        // authority 到首个 `/`、`?`、`#` 之前。
        let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.is_empty() || authority.chars().any(char::is_whitespace) {
            return Err(invalid());
        }
        // 仅取最后一个 `@` 之后的部分，防止 `127.0.0.1@evil.com` 伪装主机。
        let host_port = authority.rsplit('@').next().unwrap_or_default();
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let Some((inner, tail)) = rest.split_once(']') else {
                return Err(invalid());
            };
            (inner, tail.strip_prefix(':'))
        } else {
            match host_port.rsplit_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (host_port, None),
            }
        };
        // 端口若存在必须为数字（Swift：`:` 结尾视为无端口，`:abc` 无效）。
        if let Some(port) = port {
            if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
        }
        // 主机名只允许 IPv4 / IPv6 / 域名字符；无方括号的 IPv6（`::1:9090`）无效。
        if host.is_empty()
            || host.contains('[')
            || host.contains(']')
            || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == ':' || c == '-' || c == '_')
        {
            return Err(invalid());
        }
        let host = host.to_lowercase();
        if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
            return Err(ClashAPIError::NonLoopbackRejected(host));
        }
        Ok(Self::Http { url: candidate.to_string() })
    }
}
