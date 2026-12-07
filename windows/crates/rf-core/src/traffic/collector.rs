//! 1 秒级流量增量采集与实时出站合规校验（对应 Swift `TrafficCollector`）。
//!
//! 每次 `poll_once` 拉取一次 Clash `/connections` 快照（[`ClashConnectionsSnapshot`]），按连接
//! 累计的 `upload` / `download` 计数算出**增量**，把围栏内应用的流量按小时桶、按主机按天写入
//! 数据库；同时判定当前终端出站（`chains.first`）是否符合「专线通行 / 全阻断」的预期，偏离时
//! 写入 `off_route` 告警。
//!
//! 关键行为（与 Swift 版逐条对齐）：
//! - **非负增量**：同一连接两次快照的计数只增不减，下降按 0 处理；新连接按当前计数全额计增量。
//! - **关闭连接剪枝**：快照中消失的连接从内部计数器与已告警集合中移除，避免内存泄漏，也让新
//!   连接重新计一次「连接数」。
//! - **出站合规**：全阻断模式（`master_enabled && (block_all_managed || is_force_blocking)`）要求
//!   终端出站为 `REJECT`/`REJECT-DROP`；否则在配置了 WireGuard 出站时要求终端出站等于它。
//!   只有 `enabled == true` 的围栏应用才做合规判定与告警，但所有被识别应用的流量都会被记录。
//! - **重载抑制窗口**：`begin_reload_suppression` / `end_reload_suppression` 之后 `2.5s` 内不做
//!   `off_route` 判定与告警，避免重载瞬间的抖动误报。
//! - **隐私**：入库主机名统一经 `DatabaseManager::sanitize_host_for_storage` 清洗，绝不落 URL
//!   路径或查询参数。
//!
//! 设计取舍：
//! - Rust 版为同步、可确定性状态机（时间由调用方传入），`poll_once` 只拉一次快照；**周期调度
//!   （对应 Swift `startPolling` 的 1s 循环）交由上层驱动**，与本仓库 `WatchdogService` 的
//!   确定性 `poll_once` 设计一致。
//! - Clash 客户端通过 [`ConnectionsProvider`] 抽象，测试可注入确定性快照。
//!
//! 公开接口：
//! - [`TrafficCollector`]、[`TrafficSnapshotResult`]、[`TrafficPollingContext`]
//! - [`ConnectionsProvider`]、[`TrafficCollectorError`]
//! - [`TrafficCollector::process_snapshot`]、[`TrafficCollector::poll_once`]、[`TrafficCollector::match_app`]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use crate::models::{
    AlertRecord, AlertType, AppSettings, ClashConnectionsSnapshot, LiveConnection, ManagedApp,
};
use crate::rules::app_path_matcher::AppPathMatcher;
use crate::storage::database::{DatabaseError, DatabaseManager};

/// 采集器拉取连接快照的能力（可注入的系统接口）。
pub trait ConnectionsProvider: Send + Sync {
    /// 读取一次 Clash `/connections` 快照。
    fn get_connections(&self) -> Result<ClashConnectionsSnapshot, String>;
}

/// 采集过程中的错误。
#[derive(Debug)]
pub enum TrafficCollectorError {
    /// 拉取连接快照失败。
    Connection(String),
    /// 数据库操作失败。
    Database(DatabaseError),
}

impl std::fmt::Display for TrafficCollectorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connection(message) => write!(f, "拉取连接快照失败：{message}"),
            Self::Database(err) => write!(f, "数据库操作失败：{err}"),
        }
    }
}

impl std::error::Error for TrafficCollectorError {}

impl From<DatabaseError> for TrafficCollectorError {
    fn from(err: DatabaseError) -> Self {
        Self::Database(err)
    }
}

/// 一次采集的上下文（对应 Swift `TrafficPollingContext`）。
#[derive(Debug, Clone)]
pub struct TrafficPollingContext {
    pub apps: Vec<ManagedApp>,
    pub settings: AppSettings,
    pub is_force_blocking: bool,
}

impl TrafficPollingContext {
    pub fn new(apps: Vec<ManagedApp>, settings: AppSettings, is_force_blocking: bool) -> Self {
        Self {
            apps,
            settings,
            is_force_blocking,
        }
    }
}

/// 一次快照处理的结果（对应 Swift `TrafficSnapshotResult`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrafficSnapshotResult {
    pub live_connections: Vec<LiveConnection>,
    pub emitted_alerts: Vec<AlertRecord>,
    pub per_app_active_counts: BTreeMap<String, usize>,
    pub off_route_app_ids: BTreeSet<String>,
    pub strategy_group_connection_ids: BTreeSet<String>,
}

impl TrafficSnapshotResult {
    /// 是否存在经策略组跳转的连接。
    pub fn has_strategy_group_hop(&self) -> bool {
        !self.strategy_group_connection_ids.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct CounterPair {
    upload: i64,
    download: i64,
}

#[derive(Debug, Clone, Copy, Default)]
struct AppDeltaAccumulator {
    up_bytes: i64,
    down_bytes: i64,
    conn_count: i64,
    via_wg_up: i64,
    via_wg_down: i64,
    off_route_conn: i64,
}

/// 流量采集与出站合规校验器（对应 Swift `TrafficCollector`）。
pub struct TrafficCollector {
    database: Arc<DatabaseManager>,
    post_reload_suppression_seconds: f64,
    previous_counters: BTreeMap<String, CounterPair>,
    alerted_off_route_connection_ids: BTreeSet<String>,
    is_reloading: bool,
    reload_suppression_until: Option<f64>,
}

impl TrafficCollector {
    /// 构造采集器。`post_reload_suppression_seconds` 为负时按 0 处理。
    pub fn new(database: Arc<DatabaseManager>, post_reload_suppression_seconds: f64) -> Self {
        Self {
            database,
            post_reload_suppression_seconds: post_reload_suppression_seconds.max(0.0),
            previous_counters: BTreeMap::new(),
            alerted_off_route_connection_ids: BTreeSet::new(),
            is_reloading: false,
            reload_suppression_until: None,
        }
    }

    /// 默认抑制窗口为 2.5 秒。
    pub fn with_database(database: Arc<DatabaseManager>) -> Self {
        Self::new(database, 2.5)
    }

    /// 重载抑制窗口（秒）。
    pub fn post_reload_suppression_seconds(&self) -> f64 {
        self.post_reload_suppression_seconds
    }

    /// 开始重载：进入抑制并在结束后再持续一个抑制窗口。
    pub fn begin_reload_suppression(&mut self, now: f64) {
        self.is_reloading = true;
        self.reload_suppression_until = Some(now + self.post_reload_suppression_seconds);
    }

    /// 结束重载：退出「正在重载」，但仍保留一个抑制窗口。
    pub fn end_reload_suppression(&mut self, now: f64) {
        self.is_reloading = false;
        self.reload_suppression_until = Some(now + self.post_reload_suppression_seconds);
    }

    /// 当前是否处于抑制窗口内。
    pub fn is_suppression_active(&self, now: f64) -> bool {
        if self.is_reloading {
            return true;
        }
        self.reload_suppression_until.is_some_and(|until| now < until)
    }

    /// 当前追踪的连接 ID 集合。
    pub fn tracked_connection_ids(&self) -> BTreeSet<String> {
        self.previous_counters.keys().cloned().collect()
    }

    /// 清空全部内部状态。
    pub fn reset_state(&mut self) {
        self.previous_counters.clear();
        self.alerted_off_route_connection_ids.clear();
        self.is_reloading = false;
        self.reload_suppression_until = None;
    }

    /// 拉取一次连接快照并处理（对应 Swift `pollOnce`）。
    pub fn poll_once<P: ConnectionsProvider + ?Sized>(
        &mut self,
        provider: &P,
        apps: &[ManagedApp],
        settings: &AppSettings,
        is_force_blocking: bool,
        now: i64,
    ) -> Result<TrafficSnapshotResult, TrafficCollectorError> {
        let snapshot = provider
            .get_connections()
            .map_err(TrafficCollectorError::Connection)?;
        Ok(self.process_snapshot(&snapshot, apps, settings, is_force_blocking, now)?)
    }

    /// 处理一次连接快照（对应 Swift `processSnapshot`，确定性纯逻辑 + 写库）。
    pub fn process_snapshot(
        &mut self,
        snapshot: &ClashConnectionsSnapshot,
        apps: &[ManagedApp],
        settings: &AppSettings,
        is_force_blocking: bool,
        now: i64,
    ) -> Result<TrafficSnapshotResult, DatabaseError> {
        let connections = snapshot.connections.as_deref().unwrap_or(&[]);
        let suppressed = self.is_suppression_active(now as f64);
        let hour_ts = DatabaseManager::hour_timestamp(now);
        let day = DatabaseManager::day_string(now);

        let mut next_counters: BTreeMap<String, CounterPair> = BTreeMap::new();
        let mut live_connections: Vec<LiveConnection> = Vec::new();
        let mut emitted_alerts: Vec<AlertRecord> = Vec::new();
        let mut per_app_active_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut off_route_app_ids: BTreeSet<String> = BTreeSet::new();
        let mut strategy_group_connection_ids: BTreeSet<String> = BTreeSet::new();
        let mut app_deltas: BTreeMap<String, AppDeltaAccumulator> = BTreeMap::new();
        let mut host_deltas: BTreeMap<(String, String), (i64, i64)> = BTreeMap::new();

        let configured_wg = settings.wg_outbound_name.trim().to_string();
        // 注意：布尔优先级与 Swift 版一致。
        let enforce_blocking = settings.master_enabled && (settings.block_all_managed || is_force_blocking);
        let enforce_wireguard =
            settings.master_enabled && !enforce_blocking && !configured_wg.is_empty();

        for conn in connections {
            let current_up = conn.upload.max(0);
            let current_down = conn.download.max(0);

            let (up_delta, down_delta, is_new_connection) =
                match self.previous_counters.get(&conn.id) {
                    Some(prev) => (
                        (current_up - prev.upload).max(0),
                        (current_down - prev.download).max(0),
                        false,
                    ),
                    None => (current_up, current_down, true),
                };
            next_counters.insert(
                conn.id.clone(),
                CounterPair {
                    upload: current_up,
                    download: current_down,
                },
            );

            let process_path = conn.metadata.process_path.clone().unwrap_or_default();
            let process_name = conn.metadata.process.clone().unwrap_or_default();
            let matched_app = Self::match_app(&process_path, &process_name, apps);

            let terminal_outbound = conn.terminal_outbound().to_string();
            let passed_strategy_group = conn.chains.len() > 1;
            if passed_strategy_group {
                strategy_group_connection_ids.insert(conn.id.clone());
            }

            let raw_host = match conn.metadata.host.as_deref() {
                Some(host) if !host.is_empty() => host.to_string(),
                _ => conn.metadata.destination_ip.clone().unwrap_or_default(),
            };
            let sanitized_host = DatabaseManager::sanitize_host_for_storage(&raw_host);

            let mut is_off_route = false;
            if let Some(app) = matched_app {
                *per_app_active_counts.entry(app.id.clone()).or_insert(0) += 1;

                let via_wg = !configured_wg.is_empty() && terminal_outbound == configured_wg;

                // 只对已加入围栏（enabled）的应用做出站合规判定与告警。
                if app.enabled {
                    if enforce_blocking {
                        let upper = terminal_outbound.to_uppercase();
                        if upper != "REJECT" && upper != "REJECT-DROP" {
                            is_off_route = true;
                        }
                    } else if enforce_wireguard && terminal_outbound != configured_wg {
                        is_off_route = true;
                    }
                }

                {
                    let acc = app_deltas.entry(app.id.clone()).or_default();
                    acc.up_bytes += up_delta;
                    acc.down_bytes += down_delta;
                    if is_new_connection {
                        acc.conn_count += 1;
                    }
                    if via_wg {
                        acc.via_wg_up += up_delta;
                        acc.via_wg_down += down_delta;
                    }

                    if is_off_route && !suppressed && !self.alerted_off_route_connection_ids.contains(&conn.id) {
                        self.alerted_off_route_connection_ids.insert(conn.id.clone());
                        acc.off_route_conn += 1;
                        off_route_app_ids.insert(app.id.clone());

                        let expected_label =
                            if enforce_blocking { "REJECT".to_string() } else { configured_wg.clone() };
                        let hop_info = if passed_strategy_group {
                            format!("（经策略组跳转：{}）", conn.chains.join(" <- "))
                        } else {
                            String::new()
                        };
                        let target_label = if sanitized_host.is_empty() {
                            conn.metadata
                                .destination_ip
                                .clone()
                                .unwrap_or_else(|| String::from("unknown"))
                        } else {
                            sanitized_host.clone()
                        };
                        let terminal_label = if terminal_outbound.is_empty() {
                            String::from("<空>")
                        } else {
                            terminal_outbound.clone()
                        };
                        let detail = format!(
                            "{} 连接 {} 实际出站为 {}，预期 {}{}",
                            app.name, target_label, terminal_label, expected_label, hop_info
                        );
                        let alert = AlertRecord {
                            id: 0,
                            timestamp: now,
                            app_id: Some(app.id.clone()),
                            alert_type: AlertType::OffRoute,
                            detail,
                        };
                        let persisted = self.database.insert_alert(&alert)?;
                        emitted_alerts.push(persisted);
                    }
                }

                if !sanitized_host.is_empty() && (up_delta > 0 || down_delta > 0) {
                    let key = (app.id.clone(), sanitized_host.clone());
                    let pair = host_deltas.entry(key).or_insert((0, 0));
                    pair.0 += up_delta;
                    pair.1 += down_delta;
                }
            }

            live_connections.push(LiveConnection {
                id: conn.id.clone(),
                app_id: matched_app.map(|app| app.id.clone()),
                host: sanitized_host,
                destination_ip: conn.metadata.destination_ip.clone().unwrap_or_default(),
                destination_port: conn.metadata.destination_port.clone().unwrap_or_default(),
                network: conn.metadata.network.clone().unwrap_or_default(),
                process_path,
                process_name,
                chains: conn.chains.clone(),
                terminal_outbound,
                upload_bytes: current_up,
                download_bytes: current_down,
                rule: conn.rule.clone().unwrap_or_default(),
                is_off_route: is_off_route && !suppressed,
                start: conn.start.clone(),
            });
        }

        // 清理已关闭连接：更新计数器并裁剪已告警集合。
        let active_ids: BTreeSet<String> = next_counters.keys().cloned().collect();
        self.previous_counters = next_counters;
        self.alerted_off_route_connection_ids = self
            .alerted_off_route_connection_ids
            .intersection(&active_ids)
            .cloned()
            .collect();

        for (app_id, acc) in &app_deltas {
            self.database.record_traffic_delta(
                app_id,
                hour_ts,
                acc.up_bytes,
                acc.down_bytes,
                acc.conn_count,
                acc.via_wg_up,
                acc.via_wg_down,
                acc.off_route_conn,
            )?;
        }
        for ((app_id, host), (up, down)) in &host_deltas {
            self.database.record_host_delta(app_id, &day, host, *up, *down)?;
        }

        Ok(TrafficSnapshotResult {
            live_connections,
            emitted_alerts,
            per_app_active_counts,
            off_route_app_ids,
            strategy_group_connection_ids,
        })
    }

    /// 进程匹配（对应 Swift `matchApp`，与 `rules/app_path_matcher.rs` 口径一致）。
    ///
    /// 优先按进程路径匹配（取最长命中的目标路径），否则退回按进程名前缀匹配。
    pub fn match_app<'a>(
        process_path: &str,
        process_name: &str,
        apps: &'a [ManagedApp],
    ) -> Option<&'a ManagedApp> {
        let normalized_proc_path = AppPathMatcher::normalize_path(process_path);
        if !normalized_proc_path.is_empty() {
            let mut best_match: Option<(&ManagedApp, usize)> = None;
            for app in apps {
                for target in app.all_match_paths() {
                    if AppPathMatcher::matches(&normalized_proc_path, &target) {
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

        let trimmed_name = process_name.trim();
        if trimmed_name.is_empty() {
            return None;
        }
        for app in apps {
            if let Some(prefix) = AppPathMatcher::process_name_prefix(&app.exe_path, Some(&app.name)) {
                if trimmed_name == prefix || trimmed_name.starts_with(&format!("{prefix} ")) {
                    return Some(app);
                }
            }
        }
        None
    }
}
