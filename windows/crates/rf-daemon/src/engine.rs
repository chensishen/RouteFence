//! 守护引擎：三态状态机、GUI 心跳失效安全、WFP 过滤器集的应用与撤销，以及 IPC 请求分发。
//!
//! 引擎本身不调用任何 Windows API：过滤器安装通过 [`FenceBackend`] trait 注入，App ID
//! 解析通过 [`crate::app_id::AppIdResolver`] 注入，时间通过 [`Clock`] 注入。这样全部
//! 判定逻辑都能在 macOS 上单元测试；`/windows` 下的真实实现见 `wfp_win.rs`。
//!
//! # 失效安全（Fail-Safe）
//!
//! - 服务正常停止：先 [`FenceBackend::clear_filters`] 撤销全部过滤器，再退出。
//! - 服务崩溃：WFP 过滤器装在动态会话里（`FWPM_SESSION_FLAG_DYNAMIC`），会话随进程
//!   结束由 BFE 自动清理，不会留下"围栏已关但应用仍断网"的残留（见 `wfp_win.rs`）。
//! - GUI 心跳超时：超过 [`GuardianEngine::heartbeat_timeout`] 未收到任何 GUI 请求时，
//!   进入 `paused` 并撤销阻断。这与"失效即断网"方向相反，是有意取舍：GUI 崩溃且用户
//!   无法打开界面时，不能把应用永久锁死。超时值是配置项（见 `settings.rs`）。

use std::time::{Duration, Instant};

use rf_core::AppPathMatcher;
use rf_proto::{GuardianConfig, GuardianIPCCommand, GuardianIPCRequest, GuardianIPCResponse, GuardianState, GuardianStatus};

use crate::app_id::{AppIdResolver, PlannedApp, plan_apps};
use crate::decision::{self, GuardianDecision};
use crate::filters::{FilterSpec, plan_filters};

/// 过滤器后端：把一组过滤器变成实际生效的 WFP 对象，或全部撤销。
///
/// `Send` 是服务层把引擎放进 `Arc<Mutex<_>>` 供 IPC 工作线程共享所必需的。
pub trait FenceBackend: Send {
    /// 用 `filters` 原子替换当前阻断集合（实现应使用单事务，避免短暂放行）。
    fn replace_filters(&mut self, filters: &[FilterSpec]) -> Result<(), String>;
    /// 撤销全部过滤器。
    fn clear_filters(&mut self) -> Result<(), String>;
    /// 刷新系统 DNS 缓存。
    fn flush_dns(&mut self) -> Result<(), String>;
}

/// 时间源，便于测试注入。
pub trait Clock {
    fn now(&self) -> Instant;
    fn unix_ms(&self) -> u64;
}

/// 真实系统时钟。
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }

    fn unix_ms(&self) -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

/// 已安装的过滤器集签名，用于避免每次心跳都重建过滤器。
#[derive(Debug, Clone, PartialEq, Eq)]
struct AppliedFence {
    app_ids: Vec<Vec<u16>>,
    allow_lan: bool,
}

impl AppliedFence {
    fn from_plan(apps: &[PlannedApp], allow_lan: bool) -> Self {
        let mut app_ids: Vec<Vec<u16>> = apps.iter().map(|a| a.app_id.clone()).collect();
        app_ids.sort();
        Self { app_ids, allow_lan }
    }
}

/// 守护引擎。
pub struct GuardianEngine<B: FenceBackend> {
    backend: B,
    resolver: Box<dyn AppIdResolver + Send>,
    heartbeat_timeout: Duration,
    /// 必须排除的自身可执行文件路径（规范化后比较），用于防御性排除 RouteFence 自身。
    self_paths: Vec<String>,
    /// 守护进程 PID（写进状态）。
    daemon_pid: u32,
    state: GuardianState,
    /// 最近一次成功应用（或应应用）的配置。
    config: Option<GuardianConfig>,
    /// 最近一次收到 GUI 请求的时间；`None` 表示本次服务运行以来尚未收到任何请求。
    last_request: Option<Instant>,
    applied: Option<AppliedFence>,
    last_error: Option<String>,
    last_reason: String,
    updated_at_ms: u64,
}

impl<B: FenceBackend> GuardianEngine<B> {
    pub fn new(
        backend: B,
        resolver: Box<dyn AppIdResolver + Send>,
        heartbeat_timeout: Duration,
        self_paths: Vec<String>,
        daemon_pid: u32,
    ) -> Self {
        let self_paths = self_paths
            .into_iter()
            .map(|path| AppPathMatcher::normalize_path(&path).to_lowercase())
            .filter(|path| !path.is_empty())
            .collect();
        Self {
            backend,
            resolver,
            heartbeat_timeout,
            self_paths,
            daemon_pid,
            state: GuardianState::Paused,
            config: None,
            last_request: None,
            applied: None,
            last_error: None,
            last_reason: "守护启动，等待 GUI 首次同步".into(),
            updated_at_ms: 0,
        }
    }

    pub fn heartbeat_timeout(&self) -> Duration {
        self.heartbeat_timeout
    }

    pub fn state(&self) -> GuardianState {
        self.state
    }

    /// 处理一条已通过鉴权的 IPC 请求。
    ///
    /// 任何经鉴权的请求都刷新心跳（GUI 在线即说明它还能撤销围栏），随后按命令分发。
    pub fn handle_request(&mut self, request: GuardianIPCRequest, clock: &dyn Clock) -> GuardianIPCResponse {
        self.last_request = Some(clock.now());
        match request.command {
            GuardianIPCCommand::SyncConfig(config) => {
                let result = self.sync_config(config, clock);
                match result {
                    Ok(()) => {
                        self.updated_at_ms = clock.unix_ms();
                        GuardianIPCResponse::new(request.request_id, true, Some(self.status(clock)), None)
                    }
                    Err(err) => GuardianIPCResponse::new(
                        request.request_id,
                        false,
                        Some(self.status(clock)),
                        Some(err),
                    ),
                }
            }
            GuardianIPCCommand::Status => {
                self.updated_at_ms = clock.unix_ms();
                GuardianIPCResponse::new(request.request_id, true, Some(self.status(clock)), None)
            }
            GuardianIPCCommand::FlushDNS => {
                let result = self.backend.flush_dns();
                match result {
                    Ok(()) => {
                        self.updated_at_ms = clock.unix_ms();
                        GuardianIPCResponse::new(request.request_id, true, Some(self.status(clock)), None)
                    }
                    Err(err) => {
                        self.last_error = Some(format!("刷新 DNS 失败：{err}"));
                        GuardianIPCResponse::new(request.request_id, false, Some(self.status(clock)), Some(err))
                    }
                }
            }
            GuardianIPCCommand::Shutdown => {
                let response = GuardianIPCResponse::new(request.request_id, true, None, None);
                // 响应先返回，真正退出由服务层在发送响应后触发。
                response
            }
        }
    }

    /// 应用一份新配置。
    pub fn sync_config(&mut self, config: GuardianConfig, clock: &dyn Clock) -> Result<(), String> {
        let sanitized = config.sanitized();
        let decision = decision::evaluate(self.state, self.config.as_ref(), &sanitized, None);
        let flush = decision.should_flush_dns;
        let result = self.apply_decision(&decision, &sanitized, clock, flush);
        // 无论应用成功与否都记录配置与目标状态：失败时下一 tick 会重试。
        self.state = decision.target_state;
        self.last_reason = decision.reason.clone();
        self.config = Some(sanitized);
        self.updated_at_ms = clock.unix_ms();
        result
    }

    /// 周期检查（由服务循环每 ~1 秒调用一次）。
    ///
    /// - 心跳超时 → 进入 `paused` 并撤销阻断。
    /// - 目标为 `blocking` 但当前过滤器集与目标不一致（例如上次安装失败）→ 重试。
    ///
    /// 返回 `true` 表示状态发生了变化。
    pub fn tick(&mut self, clock: &dyn Clock) -> bool {
        // 1. 心跳超时。
        if let Some(last) = self.last_request {
            if self.state != GuardianState::Paused && clock.now().duration_since(last) > self.heartbeat_timeout {
                let was_blocking = self.state == GuardianState::Blocking;
                let _ = self.backend.clear_filters();
                self.applied = None;
                self.state = GuardianState::Paused;
                self.last_reason = "GUI 心跳超时，守护暂停并撤销阻断（失效安全）".into();
                self.last_error = Some(format!(
                    "超过 {} 秒未收到 GUI 请求，已进入 paused 并撤销阻断",
                    self.heartbeat_timeout.as_secs()
                ));
                if was_blocking {
                    let _ = self.backend.flush_dns();
                }
                self.updated_at_ms = clock.unix_ms();
                return true;
            }
        }

        // 2. 目标为 blocking 时确保过滤器已按目标安装。
        if self.state == GuardianState::Blocking {
            if let Some(config) = self.config.clone() {
                let desired = self.desired_fence(&config);
                if self.applied.as_ref() != desired.as_ref() {
                    let flush = false;
                    if let Err(err) = self.enforce(&config, flush) {
                        self.last_error = Some(err);
                    }
                    return true;
                }
            }
        }
        false
    }

    /// 服务停止前的清理。
    pub fn shutdown(&mut self, clock: &dyn Clock) {
        let _ = self.backend.clear_filters();
        self.applied = None;
        self.state = GuardianState::Paused;
        self.last_reason = "守护停止，已撤销全部过滤器".into();
        self.updated_at_ms = clock.unix_ms();
    }

    /// 组装状态快照。
    pub fn status(&self, clock: &dyn Clock) -> GuardianStatus {
        let mut status = GuardianStatus::new();
        status.state = self.state;
        status.daemon_pid = self.daemon_pid;
        status.mihomo_pid = None;
        status.mihomo_running = false;
        // Windows 版不安装拆分路由、不使用内置 TUN。
        status.routes_installed = false;
        status.ipv6_routes_installed = false;
        status.tun_active = false;
        status.binary_version = rf_core::models::paths::DAEMON_BINARY_VERSION.to_string();
        status.last_error = self.last_error.clone();
        status.updated_at = if self.updated_at_ms == 0 { clock.unix_ms() } else { self.updated_at_ms };
        status
    }

    /// 当前决策原因（供日志）。
    pub fn last_reason(&self) -> &str {
        &self.last_reason
    }

    /// 最近一次错误（供日志）。
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    // ------------------------------------------------------------------
    // 内部
    // ------------------------------------------------------------------

    fn apply_decision(
        &mut self,
        decision: &GuardianDecision,
        config: &GuardianConfig,
        clock: &dyn Clock,
        flush: bool,
    ) -> Result<(), String> {
        match decision.target_state {
            GuardianState::Blocking => self.enforce(config, flush),
            GuardianState::Paused | GuardianState::YieldedToVpn => {
                let had_filters = self.applied.take().is_some();
                let result = self.backend.clear_filters();
                if let Err(err) = result {
                    self.last_error = Some(format!("撤销过滤器失败：{err}"));
                    return Err(format!("撤销过滤器失败：{err}"));
                }
                if flush || had_filters {
                    if let Err(err) = self.backend.flush_dns() {
                        self.last_error = Some(format!("刷新 DNS 失败：{err}"));
                    }
                }
                self.updated_at_ms = clock.unix_ms();
                Ok(())
            }
        }
    }

    /// 计算目标过滤器集并安装（必要时跳过重复安装）。
    fn enforce(&mut self, config: &GuardianConfig, flush: bool) -> Result<(), String> {
        let Some(desired_plan) = self.desired_plan(config) else {
            // 没有可安装的应用：等价于放行，撤销过滤器。
            return match self.applied.take() {
                Some(_) => self.backend.clear_filters().map_err(|err| format!("撤销过滤器失败：{err}")),
                None => Ok(()),
            };
        };

        let signature = AppliedFence::from_plan(&desired_plan, config.allow_lan);
        if self.applied.as_ref() == Some(&signature) {
            return Ok(());
        }

        let filters = plan_filters(&desired_plan, config.allow_lan);
        let result = self.backend.replace_filters(&filters);
        match result {
            Ok(()) => {
                self.applied = Some(signature);
                self.last_error = None;
                if flush {
                    if let Err(err) = self.backend.flush_dns() {
                        self.last_error = Some(format!("刷新 DNS 失败：{err}"));
                    }
                }
                Ok(())
            }
            Err(err) => {
                self.applied = None;
                self.last_error = Some(format!("安装 WFP 过滤器失败：{err}"));
                Err(format!("安装 WFP 过滤器失败：{err}"))
            }
        }
    }

    fn desired_fence(&mut self, config: &GuardianConfig) -> Option<AppliedFence> {
        self.desired_plan(config).map(|apps| AppliedFence::from_plan(&apps, config.allow_lan))
    }

    /// 由配置计算要阻断的应用（排除受保护路径与 RouteFence 自身）。
    fn desired_plan(&mut self, config: &GuardianConfig) -> Option<Vec<PlannedApp>> {
        let mut paths: Vec<String> = Vec::new();
        for app in config.enabled_apps() {
            let mut candidates = vec![app.bundle_path.clone()];
            candidates.extend(app.extra_paths.iter().cloned());
            for path in candidates {
                let normalized = AppPathMatcher::normalize_path(&path);
                if normalized.is_empty() {
                    continue;
                }
                // 防御性再过滤：受保护路径（Clash / VPN 客户端、系统目录）与 RouteFence 自身。
                if AppPathMatcher::is_protected_system_or_clash_path(&normalized) {
                    continue;
                }
                if self.self_paths.iter().any(|own| *own == normalized.to_lowercase()) {
                    continue;
                }
                if !paths.contains(&normalized) {
                    paths.push(normalized);
                }
            }
        }
        let (planned, failed) = plan_apps(self.resolver.as_ref(), paths);
        if !failed.is_empty() {
            let details = failed
                .iter()
                .map(|(path, err)| format!("{path}: {err}"))
                .collect::<Vec<_>>()
                .join("; ");
            self.last_error = Some(format!("部分应用路径无法解析为 WFP App ID：{details}"));
        }
        if planned.is_empty() {
            None
        } else {
            Some(planned)
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
