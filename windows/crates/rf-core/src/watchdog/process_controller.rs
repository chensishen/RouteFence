//! 围栏内应用的只读进程检查（对应 Swift `ProcessController`）。
//!
//! 严格遵循 R2 / K5：只做只读诊断，**不挂起、不结束任何应用进程**。Windows 版不实现
//! 暂停或强制结束，仅保留查询进程是否存在的能力。
//!
//! 设计取舍：
//! - 系统调用通过 [`ProcessSnapshotSource`] 抽象。可移植逻辑（匹配、过滤、判断）只依赖这个
//!   trait；Windows 实现位于文件末尾的 `#[cfg(windows)]` 模块，macOS 等平台返回"不支持"。
//! - 匹配规则与 `rules/app_path_matcher.rs` 一致：进程路径落在应用的任一匹配路径之下即视为该
//!   应用的进程。
//!
//! 公开接口：
//! - [`RunningProcessInfo`]
//! - [`ProcessSnapshotSource`]、[`ProcessQueryError`]
//! - [`SystemProcessSnapshotSource`]（各平台构造，返回 `Result`）
//! - [`ProcessController::running_processes`]
//! - [`ProcessController::running_processes_for`]
//! - [`ProcessController::running_pids`]
//! - [`ProcessController::is_app_running`]
//! - [`ProcessController::is_pid_running`]
//! - [`ProcessController::is_protected_system_or_clash_path`]

use crate::models::ManagedApp;
use crate::rules::app_path_matcher::AppPathMatcher;

/// 正在运行进程的只读快照（对应 Swift `RunningProcessInfo`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RunningProcessInfo {
    pub pid: u32,
    /// 规范化后的可执行文件路径。
    pub executable_path: String,
    pub process_name: String,
}

impl RunningProcessInfo {
    /// `process_name` 为空时取规范化路径的末段。
    pub fn new(pid: u32, executable_path: &str, process_name: Option<&str>) -> Self {
        let normalized = AppPathMatcher::normalize_path(executable_path);
        let process_name = match process_name {
            Some(name) if !name.is_empty() => name.to_string(),
            _ => normalized.rsplit('\\').next().unwrap_or_default().to_string(),
        };
        Self {
            pid,
            executable_path: normalized,
            process_name,
        }
    }
}

/// 进程查询错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessQueryError {
    /// 当前平台未实现进程枚举（非 Windows）。
    Unsupported,
    /// 系统调用失败，附带系统错误码。
    System(i32),
}

impl std::fmt::Display for ProcessQueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("当前平台不支持进程枚举"),
            Self::System(code) => write!(f, "进程枚举失败（系统错误 {code}）"),
        }
    }
}

impl std::error::Error for ProcessQueryError {}

/// 进程快照来源（可注入的系统接口）。
///
/// 返回每个可读取路径的活跃进程；无法读取路径的进程（例如系统保护进程）应被跳过。
pub trait ProcessSnapshotSource: Send + Sync {
    fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError>;
}

/// 围栏内应用的只读进程检查与受保护路径校验器。
pub struct ProcessController;

impl ProcessController {
    /// 判断目标路径是否属于系统核心路径、Clash 客户端或 RouteFence 自身（禁止加入围栏）。
    pub fn is_protected_system_or_clash_path(path: &str) -> bool {
        AppPathMatcher::is_protected_system_or_clash_path(path)
    }

    /// 枚举当前系统所有可读取可执行文件路径的活跃进程，按 PID 升序。
    pub fn running_processes(
        source: &dyn ProcessSnapshotSource,
    ) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
        let mut processes = source.snapshot()?;
        processes.sort_by_key(|info| info.pid);
        Ok(processes)
    }

    /// 查找指定围栏内应用当前正在运行的全部进程快照（含 `extra_paths`）。
    pub fn running_processes_for<'a>(
        app: &ManagedApp,
        snapshot: &'a [RunningProcessInfo],
    ) -> Vec<&'a RunningProcessInfo> {
        snapshot
            .iter()
            .filter(|info| AppPathMatcher::matches_app(&info.executable_path, app))
            .collect()
    }

    /// 查找指定围栏内应用当前正在运行的全部 PID（只读，供界面展示与诊断使用）。
    pub fn running_pids(app: &ManagedApp, snapshot: &[RunningProcessInfo]) -> Vec<u32> {
        Self::running_processes_for(app, snapshot)
            .into_iter()
            .map(|info| info.pid)
            .collect()
    }

    /// 判断指定围栏内应用当前是否有任意活跃进程。
    pub fn is_app_running(app: &ManagedApp, snapshot: &[RunningProcessInfo]) -> bool {
        !Self::running_pids(app, snapshot).is_empty()
    }

    /// 判断给定 PID 是否仍在进程快照中（只读查询，不打开进程句柄）。
    pub fn is_pid_running(pid: u32, snapshot: &[RunningProcessInfo]) -> bool {
        snapshot.iter().any(|info| info.pid == pid)
    }
}

/// 当前平台的系统进程快照来源。
pub struct SystemProcessSnapshotSource {
    inner: platform::PlatformSnapshotSource,
}

impl SystemProcessSnapshotSource {
    /// 构造系统实现。当前平台不支持进程枚举时返回 [`ProcessQueryError::Unsupported`]。
    pub fn new() -> Result<Self, ProcessQueryError> {
        Ok(Self {
            inner: platform::PlatformSnapshotSource::new()?,
        })
    }
}

impl ProcessSnapshotSource for SystemProcessSnapshotSource {
    fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
        self.inner.snapshot()
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod platform {
    //! Windows 实现：`CreateToolhelp32Snapshot` 枚举 PID 与映像名，
    //! `QueryFullProcessImageNameW` 读取完整路径。两者都只读取信息，不改变目标进程。

    use super::{ProcessQueryError, ProcessSnapshotSource, RunningProcessInfo};
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// 路径缓冲区长度（`QueryFullProcessImageNameW` 以字符计，取 NT 路径上限 32767）。
    const MAX_PATH_CHARS: usize = 32_768;
    /// 系统空闲进程与 System 进程的 PID，它们没有用户态映像路径。
    const SYSTEM_PIDS: [u32; 2] = [0, 4];

    pub(super) struct PlatformSnapshotSource;

    impl PlatformSnapshotSource {
        pub(super) fn new() -> Result<Self, ProcessQueryError> {
            Ok(Self)
        }
    }

    impl ProcessSnapshotSource for PlatformSnapshotSource {
        fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
            snapshot_processes()
        }
    }

    fn last_system_error() -> ProcessQueryError {
        ProcessQueryError::System(windows::core::Error::from_win32().code().0)
    }

    /// 把 `PROCESSENTRY32W::szExeFile` 里以 NUL 结尾的 UTF-16 映像名解码为字符串。
    fn decode_image_name(raw: &[u16; 260]) -> String {
        let end = raw.iter().position(|unit| *unit == 0).unwrap_or(raw.len());
        String::from_utf16_lossy(&raw[..end])
    }

    /// 打开进程并读取其完整映像路径。进程已退出或访问被拒绝时返回 `None`。
    fn process_image_path(pid: u32) -> Option<String> {
        // SAFETY: 仅传入访问权限常量与 PID；`OpenProcess` 失败时返回 `Err`，不产生句柄。
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let mut buffer = vec![0u16; MAX_PATH_CHARS];
        let mut length = buffer.len() as u32;
        // SAFETY: `handle` 是 `OpenProcess` 刚返回且尚未关闭的有效句柄；`buffer` 长度为
        // `MAX_PATH_CHARS`，`length` 以字符为单位给出该长度；`QueryFullProcessImageNameW` 的
        // 调用前提（`PROCESS_QUERY_LIMITED_INFORMATION` 权限）由上面的 `OpenProcess` 满足。
        let queried = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        };
        // SAFETY: `handle` 有效且只在此处关闭一次，之后不再使用。
        unsafe {
            let _ = CloseHandle(handle);
        }
        if queried.is_err() || length == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buffer[..length as usize]))
    }

    /// 枚举全部活跃进程。系统进程与路径不可读的进程被跳过。
    fn snapshot_processes() -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
        // SAFETY: `TH32CS_SNAPPROCESS` 与 PID 0 表示枚举全部进程；失败时返回 `Err`，
        // 成功时返回需要由调用方关闭的有效快照句柄。
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|_| last_system_error())?;

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut processes: Vec<RunningProcessInfo> = Vec::new();

        // SAFETY: `snapshot` 是有效且尚未关闭的快照句柄；`entry.dwSize` 已设为结构体大小，
        // 满足 `Process32FirstW` 的调用前提。
        let has_first = unsafe { Process32FirstW(snapshot, &mut entry) }.is_ok();
        if has_first {
            loop {
                let pid = entry.th32ProcessID;
                if !SYSTEM_PIDS.contains(&pid) {
                    if let Some(path) = process_image_path(pid) {
                        processes.push(RunningProcessInfo::new(pid, &path, Some(&decode_image_name(&entry.szExeFile))));
                    }
                }
                // SAFETY: `snapshot` 与 `entry` 的有效性同 `Process32FirstW`。
                if unsafe { Process32NextW(snapshot, &mut entry) }.is_err() {
                    break;
                }
            }
        }

        // SAFETY: 快照句柄有效且只在此处关闭一次，之后不再使用。
        unsafe {
            let _ = CloseHandle(snapshot);
        }
        Ok(processes)
    }
}

#[cfg(not(windows))]
mod platform {
    //! 非 Windows 平台：不提供系统实现，调用方得到"不支持"的错误。

    use super::{ProcessQueryError, ProcessSnapshotSource, RunningProcessInfo};

    pub(super) struct PlatformSnapshotSource;

    impl PlatformSnapshotSource {
        pub(super) fn new() -> Result<Self, ProcessQueryError> {
            Err(ProcessQueryError::Unsupported)
        }
    }

    impl ProcessSnapshotSource for PlatformSnapshotSource {
        fn snapshot(&self) -> Result<Vec<RunningProcessInfo>, ProcessQueryError> {
            Err(ProcessQueryError::Unsupported)
        }
    }
}
