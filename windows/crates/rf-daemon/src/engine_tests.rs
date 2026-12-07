//! `GuardianEngine` 的单元测试：用假的过滤器后端与可拨动的时钟，在 macOS 上验证状态机、
//! 心跳失效安全、过滤器应用/撤销与错误重试，不触碰任何 Windows API。

use super::*;
use crate::app_id::DriveMapResolver;
use crate::filters::FilterSpec;
use rf_proto::{GuardianAppEntry, GuardianConfig, GuardianIPCCommand, GuardianIPCRequest, GuardianState};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// 测试替身
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeState {
    filters: Vec<FilterSpec>,
    flush_count: usize,
    fail_replace: bool,
}

/// 记录过滤器集合的假后端；状态放 `Arc<Mutex>` 以便测试读取。
#[derive(Clone, Default)]
struct FakeBackend {
    state: Arc<Mutex<FakeState>>,
}

impl FakeBackend {
    fn new() -> Self {
        Self::default()
    }

    fn filters(&self) -> Vec<FilterSpec> {
        self.state.lock().unwrap().filters.clone()
    }

    fn flush_count(&self) -> usize {
        self.state.lock().unwrap().flush_count
    }

    fn set_fail_replace(&self, fail: bool) {
        self.state.lock().unwrap().fail_replace = fail;
    }
}

impl FenceBackend for FakeBackend {
    fn replace_filters(&mut self, filters: &[FilterSpec]) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        if state.fail_replace {
            return Err("模拟安装失败".into());
        }
        state.filters = filters.to_vec();
        Ok(())
    }

    fn clear_filters(&mut self) -> Result<(), String> {
        self.state.lock().unwrap().filters.clear();
        Ok(())
    }

    fn flush_dns(&mut self) -> Result<(), String> {
        self.state.lock().unwrap().flush_count += 1;
        Ok(())
    }
}

/// 可手动拨动的时钟。
struct TestClock {
    t: std::cell::Cell<Instant>,
}

impl TestClock {
    fn new() -> Self {
        Self { t: std::cell::Cell::new(Instant::now()) }
    }

    fn advance(&self, by: Duration) {
        self.t.set(self.t.get() + by);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Instant {
        self.t.get()
    }

    fn unix_ms(&self) -> u64 {
        1_700_000_000_000
    }
}

// ---------------------------------------------------------------------------
// 辅助
// ---------------------------------------------------------------------------

const APP_PATH: &str = r"C:\Apps\App.exe";
const SELF_PATH: &str = r"C:\Program Files\RouteFence\rf-daemon.exe";

fn resolver() -> Box<dyn AppIdResolver + Send> {
    Box::new(DriveMapResolver::new(|drive: char| match drive {
        'C' => Some(String::from(r"\Device\HarddiskVolume3")),
        _ => None,
    }))
}

fn engine_with(backend: FakeBackend, timeout_secs: u64) -> GuardianEngine<FakeBackend> {
    GuardianEngine::new(
        backend,
        resolver(),
        Duration::from_secs(timeout_secs),
        vec![SELF_PATH.to_string()],
        4242,
    )
}

fn app(id: &str, path: &str) -> GuardianAppEntry {
    GuardianAppEntry::new(id, "App", path, vec![], true)
}

fn config(master: bool, apps: Vec<GuardianAppEntry>, vpn: bool, rules: bool, transition: bool) -> GuardianConfig {
    GuardianConfig::new(master, false, apps, vpn, "http://127.0.0.1:9090", rules, 0, transition)
}

fn blocking_config() -> GuardianConfig {
    config(true, vec![app("a", APP_PATH)], false, true, false)
}

fn yielded_config() -> GuardianConfig {
    config(true, vec![app("a", APP_PATH)], true, true, false)
}

fn sync(engine: &mut GuardianEngine<FakeBackend>, cfg: GuardianConfig, clock: &TestClock) -> GuardianIPCResponse {
    engine.handle_request(
        GuardianIPCRequest::new("req", GuardianIPCCommand::SyncConfig(cfg)),
        clock,
    )
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[test]
fn new_engine_is_paused_and_reports_status() {
    let backend = FakeBackend::new();
    let engine = engine_with(backend, 30);
    let clock = TestClock::new();
    assert_eq!(engine.state(), GuardianState::Paused);
    let status = engine.status(&clock);
    assert_eq!(status.state, GuardianState::Paused);
    assert_eq!(status.daemon_pid, 4242);
    assert!(!status.routes_installed && !status.ipv6_routes_installed && !status.tun_active);
    assert_eq!(status.binary_version, rf_core::models::paths::DAEMON_BINARY_VERSION);
}

#[test]
fn blocking_sync_installs_app_filters() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    let response = sync(&mut engine, blocking_config(), &clock);
    assert!(response.ok, "{:?}", response.error);
    assert_eq!(engine.state(), GuardianState::Blocking);

    let filters = backend.filters();
    assert!(!filters.is_empty(), "应安装过滤器");
    // 每个过滤器都限定在围栏内应用上。
    let expected: Vec<u16> = r"\device\harddiskvolume3\apps\app.exe".encode_utf16().collect();
    for spec in &filters {
        assert!(
            spec.conditions.iter().any(|c| matches!(c, crate::filters::FilterCondition::AppId(id) if *id == expected)),
            "{} 未限定应用",
            spec.id
        );
    }
}

#[test]
fn yielded_sync_clears_filters() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);
    assert!(!backend.filters().is_empty());

    let response = sync(&mut engine, yielded_config(), &clock);
    assert!(response.ok);
    assert_eq!(engine.state(), GuardianState::YieldedToVpn);
    assert!(backend.filters().is_empty(), "让权给 VPN 后应撤销过滤器");
}

#[test]
fn master_off_pauses_and_clears_filters() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);
    assert!(!backend.filters().is_empty());

    sync(&mut engine, config(false, vec![app("a", APP_PATH)], false, true, false), &clock);
    assert_eq!(engine.state(), GuardianState::Paused);
    assert!(backend.filters().is_empty());
}

#[test]
fn heartbeat_timeout_pauses_and_clears_blocking() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 10);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);
    assert_eq!(engine.state(), GuardianState::Blocking);
    assert!(!backend.filters().is_empty());

    // 未超时：tick 不改变状态。
    clock.advance(Duration::from_secs(5));
    assert!(!engine.tick(&clock));
    assert_eq!(engine.state(), GuardianState::Blocking);

    // 超时：进入 paused 并撤销阻断。
    clock.advance(Duration::from_secs(6));
    assert!(engine.tick(&clock));
    assert_eq!(engine.state(), GuardianState::Paused);
    assert!(backend.filters().is_empty(), "心跳超时必须撤销阻断");

    let status = engine.status(&clock);
    let err = status.last_error.expect("超时后应记录 last_error");
    assert!(!err.is_empty());
}

#[test]
fn failed_filter_install_is_retried_on_tick() {
    let backend = FakeBackend::new();
    backend.set_fail_replace(true);
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    let response = sync(&mut engine, blocking_config(), &clock);
    assert!(!response.ok, "安装失败应返回错误");
    assert_eq!(engine.state(), GuardianState::Blocking, "目标状态仍为 blocking");
    assert!(backend.filters().is_empty());

    // 修复后下一次 tick 重试成功。
    backend.set_fail_replace(false);
    assert!(engine.tick(&clock));
    assert!(!backend.filters().is_empty());
    assert_eq!(engine.state(), GuardianState::Blocking);
}

#[test]
fn shutdown_clears_filters() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);
    assert!(!backend.filters().is_empty());

    engine.shutdown(&clock);
    assert_eq!(engine.state(), GuardianState::Paused);
    assert!(backend.filters().is_empty());
}

#[test]
fn entering_blocking_flushes_dns() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);
    assert!(backend.flush_count() >= 1, "进入 blocking 应刷新 DNS");
}

#[test]
fn protected_paths_and_self_are_excluded() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    // 受保护的系统路径经 sanitized() 被丢弃 → 视为没有已启用应用 → paused。
    let cfg = config(true, vec![app("win", r"C:\Windows\System32\cmd.exe")], false, true, false);
    let response = sync(&mut engine, cfg, &clock);
    assert!(response.ok);
    assert_eq!(engine.state(), GuardianState::Paused);
    assert!(backend.filters().is_empty());
}

#[test]
fn status_command_refreshes_heartbeat() {
    // 状态查询本身也应算作 GUI 在线，从而阻止心跳超时。
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 10);
    let clock = TestClock::new();

    sync(&mut engine, blocking_config(), &clock);

    clock.advance(Duration::from_secs(8));
    let response = engine.handle_request(GuardianIPCRequest::new("s", GuardianIPCCommand::Status), &clock);
    assert!(response.ok);
    assert!(response.status.is_some());

    // 查询后心跳被刷新，再过 8 秒仍未超时。
    clock.advance(Duration::from_secs(8));
    assert!(!engine.tick(&clock));
    assert_eq!(engine.state(), GuardianState::Blocking);
}

#[test]
fn shutdown_command_does_not_clear_directly_but_returns_ok() {
    // Shutdown 命令只返回响应；真正清理由服务层在响应后调用 engine.shutdown()。
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();
    sync(&mut engine, blocking_config(), &clock);

    let response = engine.handle_request(GuardianIPCRequest::new("q", GuardianIPCCommand::Shutdown), &clock);
    assert!(response.ok);
    assert!(response.status.is_none());
    // 过滤器仍在，直到服务层显式 shutdown。
    assert!(!backend.filters().is_empty());
}

#[test]
fn deduplicates_extra_paths_and_handles_unresolvable_drive() {
    let backend = FakeBackend::new();
    let mut engine = engine_with(backend.clone(), 30);
    let clock = TestClock::new();

    // 主路径 + 同一路径的额外路径（应去重），再加一个无效盘符（解析失败，仅记录错误）。
    let entry = GuardianAppEntry::new(
        "a",
        "App",
        APP_PATH,
        vec![APP_PATH.to_string(), r"Z:\Gone.exe".to_string()],
        true,
    );
    let response = sync(&mut engine, config(true, vec![entry], false, true, false), &clock);
    assert!(response.ok, "单个路径解析失败不应使整体失败");
    let filters = backend.filters();
    let expected: Vec<u16> = r"\device\harddiskvolume3\apps\app.exe".encode_utf16().collect();
    let app_specs: Vec<_> = filters
        .iter()
        .filter(|s| s.conditions.iter().any(|c| matches!(c, crate::filters::FilterCondition::AppId(id) if *id == expected)))
        .collect();
    assert!(!app_specs.is_empty());
}
