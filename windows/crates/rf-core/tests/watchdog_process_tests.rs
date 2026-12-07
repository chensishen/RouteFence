//! 移植自 `Tests/RouteGuardTests/WatchdogLineHealthTests.swift` 中
//! `processControllerK5Compliance` 与 `coreProcessMonitorClassification` 两个用例里
//! 与进程查询相关的部分。

use std::sync::Mutex;

use rf_core::models::ManagedApp;
#[allow(unused_imports)]
use rf_core::watchdog::process_controller::{
    ProcessController, ProcessQueryError, ProcessSnapshotSource, RunningProcessInfo,
    SystemProcessSnapshotSource,
};

/// 可注入的进程快照来源：按测试需要返回固定列表，并记录被调用的次数。
struct FixedSnapshot {
    processes: Vec<RunningProcessInfo>,
    calls: Mutex<usize>,
}

impl FixedSnapshot {
    fn new(processes: Vec<RunningProcessInfo>) -> Self {
        Self {
            processes,
            calls: Mutex::new(0),
        }
    }
}

impl ProcessSnapshotSource for FixedSnapshot {
    fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
        *self.calls.lock().unwrap() += 1;
        Ok(self.processes.clone())
    }
}

fn app(id: &str, name: &str, exe_path: &str, extra_paths: &[&str], enabled: bool) -> ManagedApp {
    let extras: Vec<String> = extra_paths.iter().map(|path| String::from(*path)).collect();
    ManagedApp::new(id, name, "com.example", exe_path, extras, enabled, true, 0)
}

#[test]
fn rejects_protected_system_and_clash_paths() {
    let protected = [
        r"C:\Windows\System32\wininit.exe",
        r"C:\Program Files\FlClash\FlClash.exe",
        r"C:\Program Files\Clash Verge\clash-verge.exe",
        r"C:\Program Files\RouteFence\RouteFence.exe",
    ];
    for path in protected {
        assert!(ProcessController::is_protected_system_or_clash_path(path), "expected protected: {path}");
    }
    assert!(!ProcessController::is_protected_system_or_clash_path(
        r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    ));
}

#[test]
fn finds_running_processes_including_extra_paths() {
    let chrome = app(
        "app-chrome",
        "Google Chrome",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        &[r"C:\Program Files\ChromeDriver\chromedriver.exe"],
        true,
    );
    let snapshot = vec![
        RunningProcessInfo::new(1002, r"C:\Program Files\Safari\Safari.exe", None),
        RunningProcessInfo::new(1000, r"C:\Program Files\Google\Chrome\Application\chrome.exe", None),
        RunningProcessInfo::new(
            1001,
            r"C:\Program Files\Google\Chrome\Application\101.0\chrome.exe",
            None,
        ),
        RunningProcessInfo::new(1003, r"C:\Program Files\ChromeDriver\chromedriver.exe", None),
    ];

    // 1001 位于 chrome.exe 的同级子目录下，而不是 chrome.exe 这一路径之下，因此不计入；
    // 1000 是主可执行文件本身，1003 由 extra_paths 匹配。
    assert_eq!(ProcessController::running_pids(&chrome, &snapshot), [1000, 1003]);
    assert!(ProcessController::is_app_running(&chrome, &snapshot));
    assert!(ProcessController::is_pid_running(1000, &snapshot));
    assert!(!ProcessController::is_pid_running(9999, &snapshot));

    // 与 AppPathMatcher::matches 一致：仅前缀相似、但不是子路径的可执行文件不属于该应用
    let lookalike = RunningProcessInfo::new(
        1004,
        r"C:\Program Files\Google\Chrome\Application Helper\chrome.exe",
        None,
    );
    let mut with_lookalike = snapshot.clone();
    with_lookalike.push(lookalike);
    assert_eq!(ProcessController::running_pids(&chrome, &with_lookalike), [1000, 1003]);

    // 停用只影响出站判定，不影响「是否在运行」（与 Swift 版一致）
    let mut disabled = chrome.clone();
    disabled.enabled = false;
    assert_eq!(ProcessController::running_pids(&disabled, &snapshot), [1000, 1003]);
}

#[test]
fn running_processes_are_sorted_by_pid() {
    let source = FixedSnapshot::new(vec![
        RunningProcessInfo::new(30, r"C:\Apps\C\c.exe", None),
        RunningProcessInfo::new(10, r"C:\Apps\A\a.exe", None),
        RunningProcessInfo::new(20, r"C:\Apps\B\b.exe", None),
    ]);
    let processes = ProcessController::running_processes(&source).unwrap();
    let pids: Vec<u32> = processes.iter().map(|info| info.pid).collect();
    assert_eq!(pids, [10, 20, 30]);
    assert_eq!(*source.calls.lock().unwrap(), 1);
}

#[test]
fn propagates_source_errors() {
    struct Failing;
    impl ProcessSnapshotSource for Failing {
        fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
            Err(ProcessQueryError::System(5))
        }
    }
    assert_eq!(
        ProcessController::running_processes(&Failing),
        Err(ProcessQueryError::System(5))
    );
    assert_eq!(
        ProcessController::running_processes(&Failing).unwrap_err().to_string(),
        "进程枚举失败（系统错误 5）"
    );
}

#[test]
fn process_name_falls_back_to_executable_file_name() {
    let named = RunningProcessInfo::new(1, r"C:\Apps\App\app.exe", Some("Custom"));
    assert_eq!(named.process_name, "Custom");
    assert_eq!(named.executable_path, r"C:\Apps\App\app.exe");

    let unnamed = RunningProcessInfo::new(2, r"C:\Apps\App\app.exe", None);
    assert_eq!(unnamed.process_name, "app.exe");

    let empty_name = RunningProcessInfo::new(3, r"C:\Apps\App\app.exe", Some(""));
    assert_eq!(empty_name.process_name, "app.exe");

    // 路径末尾多余的分隔符在规范化时被去掉
    let trailing = RunningProcessInfo::new(4, r"C:\Apps\App\app.exe\", None);
    assert_eq!(trailing.executable_path, r"C:\Apps\App\app.exe");
}

// 非 Windows 主机上系统来源不提供实现；Windows 上的真实枚举由目标平台的编译保证。
#[cfg(not(windows))]
#[test]
fn system_source_is_unsupported_off_windows() {
    assert!(matches!(
        SystemProcessSnapshotSource::new(),
        Err(ProcessQueryError::Unsupported)
    ));
}

#[test]
fn source_contains_no_suspend_or_terminate_calls() {
    // K5：进程控制只能查询，不得挂起或结束进程。
    let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/watchdog/process_controller.rs"))
        .expect("process_controller.rs should be readable");
    let forbidden = [
        "SuspendThread",
        "NtSuspendProcess",
        "TerminateProcess",
        "TerminateThread",
        "ExitProcess",
        "SIGSTOP",
        "SIGTERM",
        "SIGKILL",
    ];
    for token in forbidden {
        assert!(!source.contains(token), "forbidden K5 token `{token}` found in process_controller.rs");
    }
    // 可移植代码保持零 unsafe：unsafe 只出现在 cfg(windows) 模块内。
    let windows_module_start = source.find("#[cfg(windows)]").expect("windows module");
    let windows_module = &source[windows_module_start..];
    let portable = &source[..windows_module_start];
    assert!(!portable.contains("unsafe "), "portable code must not contain unsafe");
    assert!(windows_module.contains("#[allow(unsafe_code)]"));
}
