//! Windows 服务（仅 `cfg(windows)`）：服务控制分发器、命名管道 IPC 服务、tick 循环与优雅退出。
//!
//! 服务以 `SERVICE_WIN32_OWN_PROCESS` / `SERVICE_DEMAND_START` 注册，作为 LocalSystem 运行。
//! 启动流程：
//!
//! 1. `StartServiceCtrlDispatcherW`（由 SCM 调用 [`service_main`]）；
//! 2. 从 `%ProgramData%\RouteFence\guardian.json` 读回安装时的授权用户 SID 与心跳超时；
//! 3. 打开 WFP 动态会话（[`WfpBackend`]）；
//! 4. 启动命名管道服务端（[`rf_proto::pipe_win::NamedPipeServer`]），每个请求交给 [`GuardianEngine`]；
//! 5. 每秒 `engine.tick()` 一次，处理心跳超时与失败重试；
//! 6. 收到停止请求后 `engine.shutdown()` 撤销全部过滤器，关闭管道服务，报告 `STOPPED`。
//!
//! 所有状态变更都通过同一把 `Mutex<GuardianEngine>` 串行化，IPC 工作线程与 tick 线程共享。

use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};

use rf_proto::pipe_win::{self, NamedPipeServer, RequestHandler};

use crate::app_id::AppIdResolver;
use crate::engine::{GuardianEngine, SystemClock};
use crate::install_config::{self, InstallConfig};
use crate::settings::{DEFAULT_HEARTBEAT_TIMEOUT_SECS, MIN_HEARTBEAT_TIMEOUT_SECS};
use crate::wfp_win::{WfpBackend, WindowsAppIdResolver};

/// 服务名（SCM 注册名与管道无关）。
pub const SERVICE_NAME: &str = "RouteFenceGuardian";
/// 服务显示名。
pub const SERVICE_DISPLAY_NAME: &str = "RouteFence Guardian";

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
/// `SERVICE_STATUS_HANDLE` 的指针值（0 表示尚未注册）。以 `isize` 存放以便放进原子量。
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
/// 最近一次报告的状态，用于 `SERVICE_CONTROL_INTERROGATE`。
static CURRENT_STATE: AtomicU32 = AtomicU32::new(SERVICE_START_PENDING.0);
/// 由 `run` 命令行给出的心跳超时（秒），作为读取安装记录失败时的回退。
static CLI_TIMEOUT_SECS: AtomicU64 = AtomicU64::new(DEFAULT_HEARTBEAT_TIMEOUT_SECS);

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn report_state(state: SERVICE_STATUS_CURRENT_STATE, wait_hint_ms: u32) {
    CURRENT_STATE.store(state.0, Ordering::SeqCst);
    let raw = STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let handle = SERVICE_STATUS_HANDLE(raw as *mut core::ffi::c_void);
    let controls = if state == SERVICE_RUNNING { SERVICE_ACCEPT_STOP } else { 0 };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

/// 服务控制处理：停止请求与状态查询。
unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut core::ffi::c_void,
    _context: *mut core::ffi::c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            report_state(SERVICE_STOP_PENDING, 5000);
            0
        }
        SERVICE_CONTROL_INTERROGATE => {
            // 重新报告当前状态。
            let state = SERVICE_STATUS_CURRENT_STATE(CURRENT_STATE.load(Ordering::SeqCst));
            report_state(state, 0);
            0
        }
        _ => 0,
    }
}

/// 服务主函数（由 SCM 调用）。
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let name = wide(SERVICE_NAME);
    let handle = match RegisterServiceCtrlHandlerExW(
        PCWSTR(name.as_ptr()),
        Some(service_handler),
        None,
    ) {
        Ok(handle) => handle,
        Err(_) => return,
    };
    STATUS_HANDLE.store(handle.0 as isize, Ordering::SeqCst);
    report_state(SERVICE_START_PENDING, 10_000);

    match run_core() {
        Ok(()) => {
            log_line("守护正常退出");
        }
        Err(err) => {
            log_line(&format!("守护运行失败：{err}"));
        }
    }

    STOP_REQUESTED.store(false, Ordering::SeqCst);
    report_state(SERVICE_STOPPED, 0);
}

/// 真正的工作循环：打开后端、启动 IPC、tick，直到收到停止请求。
fn run_core() -> Result<(), String> {
    let program_data = std::env::var("ProgramData").unwrap_or_default();
    let config_path = install_config::install_config_path(&program_data);
    let (authorized_sid, heartbeat_timeout) = match std::fs::read_to_string(&config_path)
        .ok()
        .and_then(|text| InstallConfig::from_json(&text).ok())
    {
        Some(cfg) => (
            cfg.authorized_sid,
            Duration::from_secs(cfg.heartbeat_timeout_secs),
        ),
        None => {
            // 未找到安装记录（例如开发期手动运行）：退回当前进程用户 SID + 命令行超时。
            let sid = pipe_win::current_process_user_sid().map_err(|err| err.to_string())?;
            let secs = CLI_TIMEOUT_SECS.load(Ordering::SeqCst).max(MIN_HEARTBEAT_TIMEOUT_SECS);
            log_line(&format!(
                "未找到安装记录 {config_path}，回退到当前用户 SID 与 {secs}s 心跳超时"
            ));
            (sid, Duration::from_secs(secs))
        }
    };

    let backend = WfpBackend::open()?;
    let resolver: Box<dyn AppIdResolver + Send> = Box::new(WindowsAppIdResolver);
    let self_paths = self_executable_paths();
    let daemon_pid = std::process::id();
    let engine = GuardianEngine::new(backend, resolver, heartbeat_timeout, self_paths, daemon_pid);
    let engine = Arc::new(Mutex::new(engine));

    let handler_engine = engine.clone();
    let handler: RequestHandler = Arc::new(Mutex::new(Box::new(
        move |request: rf_proto::GuardianIPCRequest| {
            let mut guard = match handler_engine.lock() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.handle_request(request, &SystemClock)
        },
    )
        as Box<dyn FnMut(rf_proto::GuardianIPCRequest) -> rf_proto::GuardianIPCResponse + Send>));

    let server = NamedPipeServer::start(&authorized_sid, handler)
        .map_err(|err| format!("启动命名管道服务失败：{err}"))?;

    report_state(SERVICE_RUNNING, 0);
    log_line(&format!(
        "守护已启动（PID {daemon_pid}），管道 {}",
        pipe_win::PIPE_PATH
    ));

    // tick 循环：每秒一次，直到收到停止请求。
    while !STOP_REQUESTED.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_secs(1));
        let mut guard = match engine.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(err) = guard.last_error() {
            log_line(&format!("tick 错误：{err}"));
        }
        guard.tick(&SystemClock);
    }

    // 优雅退出：撤销全部过滤器，再关闭管道服务。
    {
        let mut guard = match engine.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        guard.shutdown(&SystemClock);
    }
    server.stop();
    log_line("已撤销全部 WFP 过滤器并停止 IPC 服务");
    Ok(())
}

/// 运行 Windows 服务控制分发器。`cli_timeout` 仅在无安装记录时作为回退。
pub fn run_service(cli_timeout: Duration) {
    CLI_TIMEOUT_SECS.store(cli_timeout.as_secs(), Ordering::SeqCst);

    let name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_ptr() as *mut u16),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];

    let result = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if let Err(err) = result {
        // 1063 = ERROR_FAILED_SERVICE_CONTROLLER_CONNECT：不是由 SCM 启动（例如在控制台直接运行）。
        eprintln!(
            "无法作为服务启动（错误 {}）：请通过服务控制管理器启动，或先运行 `rf-daemon install`。",
            err.code().0
        );
    }
}

/// 需要从阻断清单中排除的“自身”可执行文件路径（当前进程 + 安装目录）。
fn self_executable_paths() -> Vec<String> {
    let mut paths = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        paths.push(exe.to_string_lossy().to_string());
    }
    let program_files = std::env::var("ProgramFiles").unwrap_or_default();
    if !program_files.trim().is_empty() {
        paths.push(format!(r"{program_files}\RouteFence\rf-daemon.exe"));
    }
    paths
}

/// 追加一行日志到 `%ProgramData%\RouteFence\daemon.log`（尽力而为，失败忽略）。
pub fn log_line(message: &str) {
    let program_data = std::env::var("ProgramData").unwrap_or_default();
    let dir = format!("{program_data}\\RouteFence");
    let _ = std::fs::create_dir_all(&dir);
    let path = format!("{dir}\\daemon.log");
    use std::io::Write;
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(file, "{message}");
    }
}
