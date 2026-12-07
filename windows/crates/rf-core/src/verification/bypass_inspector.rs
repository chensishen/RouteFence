//! 旁路直连巡检（对应 Swift `BypassInspector`，Windows 判定方式重写）。
//!
//! 目的：发现「围栏内应用的活动连接绕过了 mihomo TUN」的情况——即某个受管应用的连接实际走了
//! 物理网卡直连，而不是经 TUN 隧道。命中后按「每应用告警冷却」写入 `bypass_suspected` 告警。
//!
//! # Windows 判定方式（与 macOS 版差异）
//! macOS 版解析 `lsof -nP -iTCP -iUDP` 输出，并用 `getifaddrs`/路由表判定。Windows 版改为：
//! 1. **活动连接枚举**：调用 IP Helper 的 `GetExtendedTcpTable`（`TCP_TABLE_OWNER_PID_ALL`）
//!    枚举当前 TCP 连接及其所属 PID（`MIB_TCPROW_OWNER_PID`）。UDP 因 IP Helper 不提供对端
//!    信息、无法判断「是否有远端对端」，故本版只基于 TCP 的 ESTABLISHED 连接判定（见报告）。
//! 2. **进程路径解析**：`OpenProcess` + `QueryFullProcessImageNameW`（只读）。
//! 3. **是否绕过 TUN**：沿用 Swift 的纯逻辑过滤——排除回环、未指定/组播、Clash Fake-IP
//!    `198.18.0.0/15`、守护自用 TUN `198.20.0.0/16`、绑定在活跃 TUN 本地 IP 上的正常隧道连接，
//!    以及 Clash 自身进程/控制口 socket；剩下且匹配某个**已启用**围栏应用的连接即视为旁路。
//! 4. **默认路由是否指向 TUN**：`GetBestInterface(0.0.0.0)` 取默认出口网卡索引，再 `GetIfEntry2`
//!    读其接口类型；类型为 `IF_TYPE_PPP`(23) / `IF_TYPE_TUNNEL`(131) 即判定默认路由指向 TUN
//!    适配器。该判定逻辑 [`default_route_targets_tun`] 为纯函数，可单测。
//!
//! 设计取舍：系统能力（连接枚举、进程路径、活跃 TUN IP、默认路由）全部通过 trait 抽象，
//! 测试注入确定性 mock；可移植的判定逻辑（地址分类、socket 过滤、应用匹配、告警冷却）单独
//! 测试。
//!
//! 公开接口：
//! - [`BypassInspector`]、[`BypassScanContext`]、[`BypassScanResult`]、[`BypassSocket`]
//! - [`ConnectionProbe`]、[`ProcessPathResolver`]、[`ActiveTunIpProvider`]、[`DefaultRouteProbe`]
//! - [`BypassProbeError`]、[`DefaultRouteInfo`]、[`default_route_targets_tun`]
//! - [`BypassInspector::scan`]、[`BypassInspector::should_inspect_socket`]、[`BypassInspector::extract_ip`]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::models::{AlertRecord, AlertType, BypassFinding, ManagedApp};
use crate::rules::app_path_matcher::AppPathMatcher;
use crate::storage::database::DatabaseManager;
use crate::verification::tun_inspector::{AdapterType, TUNInterfaceInspector};

/// 默认巡检间隔（秒）。
pub const DEFAULT_SCAN_INTERVAL_SECS: f64 = 20.0;
/// 默认每应用告警冷却（秒）。
pub const DEFAULT_ALERT_COOLDOWN_SECS: f64 = 300.0;

/// Windows 上被视为 Clash / 隧道内核的进程名（小写，可含 `.exe`）。
const ALLOWED_CLASH_PROCESS_NAMES: [&str; 14] = [
    "flclash",
    "flclashcore",
    "flclash-core",
    "clash-verge",
    "clash-verge-service",
    "clash-verge-rev",
    "verge-mihomo",
    "mihomo",
    "routeguard",
    "routefence",
    "routeguarddaemon",
    "routefence-daemon",
    "rf-daemon",
    "clash",
];

/// 巡检上下文（对应 Swift `BypassScanContext`）。
#[derive(Debug, Clone, Default)]
pub struct BypassScanContext {
    pub apps: Vec<ManagedApp>,
    pub tun_addresses: Vec<String>,
    pub clash_api_url: String,
}

impl BypassScanContext {
    pub fn new(apps: Vec<ManagedApp>, tun_addresses: Vec<String>, clash_api_url: String) -> Self {
        Self {
            apps,
            tun_addresses,
            clash_api_url,
        }
    }
}

/// 一次巡检结果（对应 Swift `BypassScanResult`；`default_route_uses_tun` 为 Windows 新增项）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BypassScanResult {
    pub findings: Vec<BypassFinding>,
    pub emitted_alerts: Vec<AlertRecord>,
    pub scanned_at: i64,
    /// 默认路由是否指向 TUN 适配器；探测失败或提前返回时为 `None`。
    pub default_route_uses_tun: Option<bool>,
}

/// 一条活动连接（取代 macOS 版解析出的 `ParsedLsofSocket`）。
///
/// `local_ip` / `remote_ip` 由端点字符串解析得到；`command` 为进程可执行文件名（可为空）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BypassSocket {
    pub command: String,
    pub pid: u32,
    pub protocol_name: String,
    pub local_endpoint: String,
    pub remote_endpoint: String,
    pub local_ip: String,
    pub remote_ip: String,
    pub state: Option<String>,
}

impl BypassSocket {
    /// 由端点字符串构造，并解析出本地/远端 IP。
    pub fn new(
        command: impl Into<String>,
        pid: u32,
        protocol_name: impl Into<String>,
        local_endpoint: impl Into<String>,
        remote_endpoint: impl Into<String>,
        state: Option<String>,
    ) -> Self {
        let local_endpoint = local_endpoint.into();
        let remote_endpoint = remote_endpoint.into();
        let local_ip = BypassInspector::extract_ip(&local_endpoint);
        let remote_ip = BypassInspector::extract_ip(&remote_endpoint);
        Self {
            command: command.into(),
            pid,
            protocol_name: protocol_name.into(),
            local_endpoint,
            remote_endpoint,
            local_ip,
            remote_ip,
            state,
        }
    }
}

/// 默认路由信息（Windows IP Helper 读取结果的抽象）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRouteInfo {
    /// `GetBestInterface` 返回的默认出口网卡索引。
    pub interface_index: u32,
    /// 该网卡的 `IF_TYPE`。
    pub interface_type: u32,
}

/// 默认路由是否指向 TUN 适配器（纯函数）。
pub fn default_route_targets_tun(info: &DefaultRouteInfo) -> bool {
    matches!(
        AdapterType::from_if_type(info.interface_type),
        AdapterType::PointToPoint | AdapterType::Tunnel
    )
}

/// 旁路巡检错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BypassProbeError {
    /// 当前平台未实现。
    Unsupported,
    /// 系统调用失败，附带错误码。
    System(i32),
    /// 其他错误信息。
    Message(String),
}

impl std::fmt::Display for BypassProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("当前平台不支持旁路巡检"),
            Self::System(code) => write!(f, "旁路巡检系统调用失败（错误码 {code}）"),
            Self::Message(message) => write!(f, "旁路巡检失败：{message}"),
        }
    }
}

impl std::error::Error for BypassProbeError {}

/// 活动连接枚举（可注入的系统接口）。
pub trait ConnectionProbe: Send + Sync {
    fn snapshot(&self) -> Result<Vec<BypassSocket>, BypassProbeError>;
}

/// 进程路径解析（可注入的系统接口）。
pub trait ProcessPathResolver: Send + Sync {
    fn resolve_path(&self, pid: u32) -> Option<String>;
}

/// 活跃 TUN 本地 IP 提供者（可注入的系统接口）。
pub trait ActiveTunIpProvider: Send + Sync {
    fn active_tun_local_ips(&self, configured_addresses: &[String]) -> BTreeSet<String>;
}

/// 默认路由探测（可注入的系统接口）。
pub trait DefaultRouteProbe: Send + Sync {
    fn default_route_via_tun(&self) -> Result<bool, BypassProbeError>;
}

// 闭包便捷实现：测试可直接用闭包注入。
impl<F> ConnectionProbe for F
where
    F: Fn() -> Result<Vec<BypassSocket>, BypassProbeError> + Send + Sync,
{
    fn snapshot(&self) -> Result<Vec<BypassSocket>, BypassProbeError> {
        self()
    }
}

impl<F> ProcessPathResolver for F
where
    F: Fn(u32) -> Option<String> + Send + Sync,
{
    fn resolve_path(&self, pid: u32) -> Option<String> {
        self(pid)
    }
}

impl<F> ActiveTunIpProvider for F
where
    F: Fn(&[String]) -> BTreeSet<String> + Send + Sync,
{
    fn active_tun_local_ips(&self, configured_addresses: &[String]) -> BTreeSet<String> {
        self(configured_addresses)
    }
}

impl<F> DefaultRouteProbe for F
where
    F: Fn() -> Result<bool, BypassProbeError> + Send + Sync,
{
    fn default_route_via_tun(&self) -> Result<bool, BypassProbeError> {
        self()
    }
}

/// 旁路直连巡检器（对应 Swift `BypassInspector`）。
pub struct BypassInspector {
    connection_probe: Arc<dyn ConnectionProbe>,
    process_path_resolver: Arc<dyn ProcessPathResolver>,
    active_tun_ip_provider: Arc<dyn ActiveTunIpProvider>,
    default_route_probe: Arc<dyn DefaultRouteProbe>,
    alert_cooldown_seconds: f64,
    /// 每个应用上次告警的时间（Unix 秒，浮点）。
    last_alert_by_app_id: BTreeMap<String, f64>,
}

impl BypassInspector {
    /// 以全套系统能力构造。
    pub fn new(
        alert_cooldown_seconds: f64,
        connection_probe: Arc<dyn ConnectionProbe>,
        process_path_resolver: Arc<dyn ProcessPathResolver>,
        active_tun_ip_provider: Arc<dyn ActiveTunIpProvider>,
        default_route_probe: Arc<dyn DefaultRouteProbe>,
    ) -> Self {
        Self {
            connection_probe,
            process_path_resolver,
            active_tun_ip_provider,
            default_route_probe,
            alert_cooldown_seconds: alert_cooldown_seconds.max(0.0),
            last_alert_by_app_id: BTreeMap::new(),
        }
    }

    /// 每应用告警冷却（秒）。
    pub fn alert_cooldown_seconds(&self) -> f64 {
        self.alert_cooldown_seconds
    }

    /// 清空告警冷却记录。
    pub fn reset_cooldowns(&mut self) {
        self.last_alert_by_app_id.clear();
    }

    /// 仅由「已配置的 TUN 地址」计算活跃 TUN 本地 IP（不含系统网卡，排除守护自用地址）。
    ///
    /// 对应 Swift `BypassInspector.activeTUNLocalIPs(configuredAddresses:)` 的纯配置部分，
    /// 便于在无系统网卡的测试环境验证「去 CIDR + 排除守护自用 IP」的语义。
    pub fn active_tun_local_ips(configured_addresses: &[String]) -> BTreeSet<String> {
        TUNInterfaceInspector::active_tun_local_ips(&[], configured_addresses)
    }

    /// 执行一次巡检（对应 Swift `scan`）。
    pub fn scan(
        &mut self,
        apps: &[ManagedApp],
        tun_addresses: &[String],
        clash_api_url: &str,
        database: Option<&DatabaseManager>,
        now: i64,
    ) -> BypassScanResult {
        let enabled_apps: Vec<&ManagedApp> = apps.iter().filter(|app| app.enabled).collect();
        if enabled_apps.is_empty() {
            return BypassScanResult {
                scanned_at: now,
                ..BypassScanResult::default()
            };
        }

        let active_tun_ips = self.active_tun_ip_provider.active_tun_local_ips(tun_addresses);

        let sockets = match self.connection_probe.snapshot() {
            Ok(sockets) => sockets,
            Err(_) => {
                return BypassScanResult {
                    scanned_at: now,
                    ..BypassScanResult::default()
                };
            }
        };

        let clash_controller_endpoint = Self::extract_controller_host_port(clash_api_url);
        let default_route_uses_tun = self.default_route_probe.default_route_via_tun().ok();

        let mut pid_path_cache: BTreeMap<u32, Option<String>> = BTreeMap::new();
        let mut findings: Vec<BypassFinding> = Vec::new();
        let mut seen_finding_ids: BTreeSet<String> = BTreeSet::new();

        for socket in &sockets {
            if !Self::should_inspect_socket(
                socket,
                &active_tun_ips,
                clash_controller_endpoint.as_deref(),
            ) {
                continue;
            }

            let resolved_path = if let Some(cached) = pid_path_cache.get(&socket.pid) {
                cached.clone()
            } else {
                let path = self.process_path_resolver.resolve_path(socket.pid);
                pid_path_cache.insert(socket.pid, path.clone());
                path
            };

            if let Some(path) = &resolved_path {
                if Self::is_clash_or_system_path(path) {
                    continue;
                }
            }

            let Some(matched_app) =
                Self::match_enabled_app(&socket.command, resolved_path.as_deref(), &enabled_apps)
            else {
                continue;
            };

            let finding = BypassFinding {
                app_id: matched_app.id.clone(),
                app_name: matched_app.name.clone(),
                pid: socket.pid,
                process_name: socket.command.clone(),
                local_address: socket.local_endpoint.clone(),
                remote_address: socket.remote_endpoint.clone(),
                protocol_name: socket.protocol_name.clone(),
                detected_at: now,
            };
            // BypassFinding 无独立 ID，按关键字段去重。
            let dedup_key = format!(
                "{}|{}|{}|{}|{}",
                finding.app_id,
                finding.pid,
                finding.protocol_name,
                finding.local_address,
                finding.remote_address
            );
            if seen_finding_ids.insert(dedup_key) {
                findings.push(finding);
            }
        }

        // 每应用告警冷却。
        let mut emitted_alerts: Vec<AlertRecord> = Vec::new();
        let mut findings_by_app: BTreeMap<String, Vec<&BypassFinding>> = BTreeMap::new();
        for finding in &findings {
            findings_by_app
                .entry(finding.app_id.clone())
                .or_default()
                .push(finding);
        }

        for app in &enabled_apps {
            let Some(app_findings) = findings_by_app.get(&app.id) else {
                continue;
            };
            let Some(first) = app_findings.first() else {
                continue;
            };
            if let Some(last) = self.last_alert_by_app_id.get(&app.id) {
                if (now as f64) - *last < self.alert_cooldown_seconds {
                    continue;
                }
            }
            self.last_alert_by_app_id.insert(app.id.clone(), now as f64);

            let extra_count = if app_findings.len() > 1 {
                format!(" 等 {} 条连接", app_findings.len())
            } else {
                String::new()
            };
            let detail = format!(
                "{}（PID {}）疑似绕过 TUN 直连：{} {} -> {}{}",
                first.app_name,
                first.pid,
                first.protocol_name,
                first.local_address,
                first.remote_address,
                extra_count
            );
            let alert = AlertRecord {
                id: 0,
                timestamp: now,
                app_id: Some(app.id.clone()),
                alert_type: AlertType::BypassSuspected,
                detail,
            };
            let stored = match database {
                Some(db) => db.insert_alert(&alert).unwrap_or(alert),
                None => alert,
            };
            emitted_alerts.push(stored);
        }

        BypassScanResult {
            findings,
            emitted_alerts,
            scanned_at: now,
            default_route_uses_tun,
        }
    }

    // MARK: - 纯判定函数

    /// 判断单个 socket 是否值得检查（过滤掉非旁路候选）。对应 Swift `shouldInspectSocket`。
    pub fn should_inspect_socket(
        socket: &BypassSocket,
        active_tun_ips: &BTreeSet<String>,
        clash_controller_endpoint: Option<&str>,
    ) -> bool {
        // 1. 过滤 Clash 自身进程。
        if Self::is_clash_command_name(&socket.command) {
            return false;
        }
        // 1b. 通配符端点（LISTEN / 未连接）与状态过滤。
        //     Swift 版在解析 lsof 时做这些过滤（要求含远端对端、TCP 仅 ESTABLISHED、
        //     UDP 排除 LISTEN/CLOSED）；此处把等价规则下移到 socket 判定，语义不变。
        if socket.local_endpoint.contains('*') || socket.remote_endpoint.contains('*') {
            return false;
        }
        if socket.local_endpoint.is_empty() || socket.remote_endpoint.is_empty() {
            return false;
        }
        if socket.protocol_name.eq_ignore_ascii_case("TCP") {
            let established = socket
                .state
                .as_deref()
                .is_some_and(|state| state.eq_ignore_ascii_case("ESTABLISHED"));
            if !established {
                return false;
            }
        } else if let Some(state) = socket.state.as_deref() {
            let upper = state.to_uppercase();
            if upper == "LISTEN" || upper == "CLOSED" {
                return false;
            }
        }
        // 2. 过滤已知 Clash 控制口 socket。
        if let Some(endpoint) = clash_controller_endpoint {
            if socket.local_endpoint == endpoint || socket.remote_endpoint == endpoint {
                return false;
            }
        }
        // 3. 过滤回环。
        if Self::is_loopback_address(&socket.local_ip) || Self::is_loopback_address(&socket.remote_ip) {
            return false;
        }
        // 4. 过滤未指定/组播/链路本地。
        if Self::is_unspecified_or_multicast(&socket.local_ip)
            || Self::is_unspecified_or_multicast(&socket.remote_ip)
        {
            return false;
        }
        // 5. 过滤 Clash Fake-IP 网段（198.18.0.0/15）。
        if Self::is_clash_fake_ip(&socket.local_ip) || Self::is_clash_fake_ip(&socket.remote_ip) {
            return false;
        }
        // 6. 过滤守护 TUN 网段（198.20.0.0/16）及守护 IPv6。
        if Self::is_guardian_tun_address(&socket.local_ip)
            || Self::is_guardian_tun_address(&socket.remote_ip)
        {
            return false;
        }
        // 7. 过滤绑定在活跃 TUN 本地 IP 上的正常隧道连接。
        if active_tun_ips.contains(&socket.local_ip)
            || active_tun_ips.contains(&socket.local_ip.to_lowercase())
        {
            return false;
        }
        true
    }

    /// 从 `ip:port` / `[v6]:port` 端点字符串提取 IP。对应 Swift `extractIP`。
    pub fn extract_ip(endpoint: &str) -> String {
        let trimmed = endpoint.trim();
        if trimmed.is_empty() || trimmed == "*" {
            return String::new();
        }
        if let Some(rest) = trimmed.strip_prefix('[') {
            if let Some(close) = rest.find(']') {
                let mut ip = &rest[..close];
                if let Some(zone) = ip.find('%') {
                    ip = &ip[..zone];
                }
                return ip.to_string();
            }
        }
        if let Some(colon) = trimmed.rfind(':') {
            let ip = &trimmed[..colon];
            if ip == "*" {
                return String::new();
            }
            return ip.to_string();
        }
        trimmed.to_string()
    }

    /// 是否回环地址（`127.0.0.0/8`、`::1`、`localhost`）。对应 Swift `isLoopbackAddress`。
    pub fn is_loopback_address(ip: &str) -> bool {
        let lower = ip.to_lowercase();
        if lower == "::1" || lower == "localhost" {
            return true;
        }
        Self::parse_ipv4_octets(&lower).is_some_and(|octets| octets.0 == 127)
    }

    /// 是否 Clash Fake-IP 网段（`198.18.0.0/15`）。对应 Swift `isClashFakeIP`。
    pub fn is_clash_fake_ip(ip: &str) -> bool {
        Self::parse_ipv4_octets(ip)
            .is_some_and(|octets| octets.0 == 198 && (octets.1 == 18 || octets.1 == 19))
    }

    /// 是否守护自用 TUN 地址（`198.20.0.0/16` 或已知守护 IPv6）。对应 Swift `isGuardianTUNAddress`。
    pub fn is_guardian_tun_address(ip: &str) -> bool {
        let lower = ip.to_lowercase();
        if crate::verification::tun_inspector::GUARDIAN_SELF_TUN_IPS.contains(&lower.as_str()) {
            return true;
        }
        Self::parse_ipv4_octets(&lower).is_some_and(|octets| octets.0 == 198 && octets.1 == 20)
    }

    /// 是否未指定/组播/链路本地地址。
    fn is_unspecified_or_multicast(ip: &str) -> bool {
        let lower = ip.to_lowercase();
        if lower == "0.0.0.0"
            || lower == "::"
            || lower.starts_with("ff")
            || lower.starts_with("fe80:")
        {
            return true;
        }
        Self::parse_ipv4_octets(&lower)
            .is_some_and(|octets| octets.0 == 0 || octets.0 >= 224)
    }

    fn parse_ipv4_octets(ip: &str) -> Option<(u8, u8, u8, u8)> {
        let parts: Vec<&str> = ip.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let a = parts[0].parse::<u8>().ok()?;
        let b = parts[1].parse::<u8>().ok()?;
        let c = parts[2].parse::<u8>().ok()?;
        let d = parts[3].parse::<u8>().ok()?;
        Some((a, b, c, d))
    }

    /// 进程名是否为 Clash / 隧道内核。对应 Swift `isClashCommandName`。
    pub fn is_clash_command_name(command: &str) -> bool {
        let lower = command.trim().to_lowercase();
        if lower.is_empty() {
            return false;
        }
        let base = lower.strip_suffix(".exe").unwrap_or(&lower);
        for allowed in ALLOWED_CLASH_PROCESS_NAMES {
            let allowed_base = allowed.strip_suffix(".exe").unwrap_or(allowed);
            if base == allowed_base {
                return true;
            }
            // 兼容进程名被截断（命令行只保留前缀）的情况。
            if base.chars().count() >= 6 && allowed_base.starts_with(base) {
                return true;
            }
        }
        false
    }

    /// 是否 Clash/系统受保护路径。对应 Swift `isClashOrSystemPath`。
    pub fn is_clash_or_system_path(path: &str) -> bool {
        AppPathMatcher::is_protected_system_or_clash_path(path)
    }

    /// 匹配已启用的围栏应用（优先路径最长命中，退回进程名前缀）。对应 Swift `matchEnabledApp`。
    pub fn match_enabled_app<'a>(
        command: &str,
        process_path: Option<&str>,
        enabled_apps: &[&'a ManagedApp],
    ) -> Option<&'a ManagedApp> {
        if let Some(path) = process_path {
            if !path.is_empty() {
                let mut best_match: Option<(&ManagedApp, usize)> = None;
                for app in enabled_apps {
                    for target in app.all_match_paths() {
                        if AppPathMatcher::matches(path, &target) {
                            let len = AppPathMatcher::normalize_path(&target).chars().count();
                            if best_match.is_none_or(|(_, best_len)| len > best_len) {
                                best_match = Some((app, len));
                            }
                        }
                    }
                }
                if let Some((app, _)) = best_match {
                    return Some(app);
                }
            }
        }

        let trimmed_cmd = command.trim();
        if trimmed_cmd.is_empty() {
            return None;
        }
        for app in enabled_apps {
            if let Some(prefix) = AppPathMatcher::process_name_prefix(&app.exe_path, Some(&app.name)) {
                if trimmed_cmd == prefix || trimmed_cmd.starts_with(&format!("{prefix} ")) {
                    return Some(app);
                }
                // 兼容命令名被截断的情况。
                if trimmed_cmd.chars().count() >= 9 && prefix.starts_with(trimmed_cmd) {
                    return Some(app);
                }
            }
        }
        None
    }

    /// 从 Clash 控制口 URL 提取 `host:port`（对应 Swift `extractControllerHostPort`）。
    fn extract_controller_host_port(clash_api_url: &str) -> Option<String> {
        use crate::models::ClashEndpoint;
        let endpoint = ClashEndpoint::parse(clash_api_url).ok()?;
        let ClashEndpoint::Http { url } = endpoint else {
            return None;
        };
        let after_scheme = url.split_once("://").map(|(_, rest)| rest).unwrap_or(&url);
        let authority = after_scheme.split(['/', '?', '#']).next()?;
        let host_port = authority.rsplit('@').next()?;
        let (host, port) = if let Some(rest) = host_port.strip_prefix('[') {
            let (inner, tail) = rest.split_once(']')?;
            (inner.to_string(), tail.strip_prefix(':').unwrap_or(""))
        } else if let Some((host, port)) = host_port.rsplit_once(':') {
            (host.to_string(), port)
        } else {
            (host_port.to_string(), "")
        };
        let port_number = if port.is_empty() {
            if url.to_lowercase().starts_with("https://") {
                443
            } else {
                80
            }
        } else {
            port.parse::<u16>().ok()?
        };
        let host_formatted = if host.contains(':') {
            format!("[{host}]")
        } else {
            host
        };
        Some(format!("{host_formatted}:{port_number}"))
    }
}

// ---------------------------------------------------------------------------
// Windows 系统实现
// ---------------------------------------------------------------------------

impl BypassInspector {
    /// 用本机系统实现构造（Windows）。非 Windows 平台返回 [`BypassProbeError::Unsupported`]。
    pub fn system() -> Result<Self, BypassProbeError> {
        Self::system_with_cooldown(DEFAULT_ALERT_COOLDOWN_SECS)
    }

    /// 用本机系统实现构造并指定告警冷却（秒）。
    #[cfg(windows)]
    pub fn system_with_cooldown(alert_cooldown_seconds: f64) -> Result<Self, BypassProbeError> {
        Ok(Self::new(
            alert_cooldown_seconds,
            Arc::new(platform::SystemConnectionProbe),
            Arc::new(platform::SystemProcessPathResolver),
            Arc::new(platform::SystemActiveTunIpProvider),
            Arc::new(platform::SystemDefaultRouteProbe),
        ))
    }

    /// 非 Windows：不支持。
    #[cfg(not(windows))]
    pub fn system_with_cooldown(_alert_cooldown_seconds: f64) -> Result<Self, BypassProbeError> {
        Err(BypassProbeError::Unsupported)
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    //! Windows IP Helper 实现：TCP 连接表枚举、进程路径解析、活跃 TUN IP、默认路由判定。

    use super::{
        ActiveTunIpProvider, BypassProbeError, BypassSocket, ConnectionProbe, DefaultRouteInfo,
        DefaultRouteProbe, ProcessPathResolver, default_route_targets_tun,
    };
    use crate::verification::tun_inspector::{SystemTunProbe, TUNInterfaceInspector, TunProbe};
    use std::collections::BTreeSet;
    use std::net::Ipv4Addr;

    use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetBestInterface, GetExtendedTcpTable, GetIfEntry2, MIB_IF_ROW2, MIB_TCPROW_OWNER_PID,
        MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// `AF_INET` 的数值形式（用于 `GetExtendedTcpTable` 的 `ulaf` 参数）。
    const AF_INET_U32: u32 = 2;
    /// 进程映像路径缓冲区字符数（NT 路径上限）。
    const MAX_PATH_CHARS: usize = 32_768;
    /// TCP 状态：ESTABLISHED（`MIB_TCP_STATE_ESTAB`）。
    const TCP_STATE_ESTABLISHED: u32 = 5;

    fn err(code: u32) -> BypassProbeError {
        BypassProbeError::System(code as i32)
    }

    /// 从 `u32`（网络字节序存储）还原 IPv4 字符串。
    fn ipv4_from_dword(raw: u32) -> String {
        Ipv4Addr::from(raw.to_ne_bytes()).to_string()
    }

    /// 从 `u32` 还原端口（低 16 位为网络字节序端口号）。
    fn port_from_dword(raw: u32) -> u16 {
        u16::from_be((raw & 0xFFFF) as u16)
    }

    fn tcp_state_name(state: u32) -> &'static str {
        match state {
            1 => "CLOSED",
            2 => "LISTEN",
            3 => "SYN_SENT",
            4 => "SYN_RECEIVED",
            TCP_STATE_ESTABLISHED => "ESTABLISHED",
            6 => "FIN_WAIT1",
            7 => "FIN_WAIT2",
            8 => "CLOSE_WAIT",
            9 => "CLOSING",
            10 => "LAST_ACK",
            11 => "TIME_WAIT",
            12 => "DELETE_TCB",
            _ => "UNKNOWN",
        }
    }

    /// 枚举 TCP 连接表。
    ///
    /// 两次调用模式：首次查询所需缓冲区字节数，再次取数据。只读，不修改系统状态。
    fn snapshot_tcp() -> Result<Vec<BypassSocket>, BypassProbeError> {
        let mut size: u32 = 0;
        // SAFETY: `ptcptable` 传 `None`、`pdwsize` 指向有效 `u32`，是查询大小的规定用法。
        let code = unsafe {
            GetExtendedTcpTable(None, &mut size, false, AF_INET_U32, TCP_TABLE_OWNER_PID_ALL, 0)
        };
        if code != ERROR_INSUFFICIENT_BUFFER.0 && code != 0 {
            return Err(err(code));
        }
        if size == 0 {
            return Ok(Vec::new());
        }
        // 以 u32 为单位分配以保证对齐要求。
        let mut buffer: Vec<u32> = vec![0u32; (size as usize).div_ceil(4).max(1)];
        let capacity_bytes = (buffer.len() * 4) as u32;
        let mut actual = capacity_bytes;
        // SAFETY: `buffer` 可写且容量不小于 `actual` 字节；`actual` 指向有效 `u32`。
        let code = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast()),
                &mut actual,
                false,
                AF_INET_U32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if code != 0 {
            return Err(err(code));
        }
        if (actual as usize) < std::mem::size_of::<MIB_TCPTABLE_OWNER_PID>() {
            return Ok(Vec::new());
        }

        // SAFETY: 调用成功，`buffer` 中是合法的 `MIB_TCPTABLE_OWNER_PID` 表（含 `dwNumEntries`
        // 条 `MIB_TCPROW_OWNER_PID`）；缓冲区按 4 字节对齐（Vec<u32>），满足结构体对齐。
        let table = buffer.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>();
        let count = unsafe { (*table).dwNumEntries } as usize;
        let rows_ptr: *const MIB_TCPROW_OWNER_PID = unsafe { (*table).table.as_ptr() };

        let mut sockets = Vec::with_capacity(count);
        for index in 0..count {
            // SAFETY: `index < count` 且 `count` 行数据全部位于 `buffer` 内，`rows_ptr` 指向首行。
            let row = unsafe { &*rows_ptr.add(index) };
            let local_ip = ipv4_from_dword(row.dwLocalAddr);
            let remote_ip = ipv4_from_dword(row.dwRemoteAddr);
            let local_port = port_from_dword(row.dwLocalPort);
            let remote_port = port_from_dword(row.dwRemotePort);
            sockets.push(BypassSocket::new(
                String::new(),
                row.dwOwningPid,
                "TCP",
                format!("{local_ip}:{local_port}"),
                format!("{remote_ip}:{remote_port}"),
                Some(tcp_state_name(row.dwState).to_string()),
            ));
        }
        Ok(sockets)
    }

    /// TCP 连接枚举实现。
    pub(super) struct SystemConnectionProbe;

    impl ConnectionProbe for SystemConnectionProbe {
        fn snapshot(&self) -> Result<Vec<BypassSocket>, BypassProbeError> {
            // Windows IP Helper 的 UDP 表不提供远端对端，无法判断「是否有远端对端」，
            // 故本版只基于 TCP 的 ESTABLISHED 连接判定旁路（详见模块文档与报告）。
            snapshot_tcp()
        }
    }

    /// 进程路径解析实现（`OpenProcess` + `QueryFullProcessImageNameW`）。
    pub(super) struct SystemProcessPathResolver;

    impl ProcessPathResolver for SystemProcessPathResolver {
        fn resolve_path(&self, pid: u32) -> Option<String> {
            if pid == 0 {
                return None;
            }
            // SAFETY: 仅传入访问权限常量与 PID；失败返回 `Err`，不产生句柄。
            let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
            let mut buffer = vec![0u16; MAX_PATH_CHARS];
            let mut length = buffer.len() as u32;
            // SAFETY: `handle` 有效且未关闭；`buffer` 长度为 `MAX_PATH_CHARS` 字符，`length` 给出容量。
            let queried = unsafe {
                QueryFullProcessImageNameW(
                    handle,
                    PROCESS_NAME_WIN32,
                    windows::core::PWSTR(buffer.as_mut_ptr()),
                    &mut length,
                )
            };
            // SAFETY: `handle` 有效且仅在此关闭一次。
            unsafe {
                let _ = CloseHandle(handle);
            }
            if queried.is_err() || length == 0 {
                return None;
            }
            Some(String::from_utf16_lossy(&buffer[..length as usize]))
        }
    }

    /// 活跃 TUN IP 提供者：系统网卡（`GetAdaptersAddresses`）+ 已配置地址。
    pub(super) struct SystemActiveTunIpProvider;

    impl ActiveTunIpProvider for SystemActiveTunIpProvider {
        fn active_tun_local_ips(&self, configured_addresses: &[String]) -> BTreeSet<String> {
            let adapters = SystemTunProbe::new()
                .ok()
                .and_then(|probe| probe.adapters().ok())
                .unwrap_or_default();
            TUNInterfaceInspector::active_tun_local_ips(&adapters, configured_addresses)
        }
    }

    /// 默认路由探测实现：`GetBestInterface(0.0.0.0)` + `GetIfEntry2` 读接口类型。
    pub(super) struct SystemDefaultRouteProbe;

    impl DefaultRouteProbe for SystemDefaultRouteProbe {
        fn default_route_via_tun(&self) -> Result<bool, BypassProbeError> {
            // 目标 0.0.0.0 即默认路由。
            let mut best_index: u32 = 0;
            // SAFETY: `pdwbestifindex` 指向有效 `u32`；函数只写该值。
            let code = unsafe { GetBestInterface(0, &mut best_index) };
            if code != 0 {
                return Err(err(code));
            }

            let mut row = MIB_IF_ROW2 {
                InterfaceIndex: best_index,
                ..Default::default()
            };
            // SAFETY: `row` 是有效可写结构体，`InterfaceIndex` 已设置。
            let code = unsafe { GetIfEntry2(&mut row) };
            if code.0 != 0 {
                return Err(err(code.0));
            }

            Ok(default_route_targets_tun(&DefaultRouteInfo {
                interface_index: best_index,
                interface_type: row.Type,
            }))
        }
    }
}
