//! 外部 Clash / Mihomo 内核进程监控（对应 Swift `CoreProcessMonitor`）。
//!
//! 周期性识别正在运行的 FlClash、Clash Verge Rev、通用 Mihomo 内核，以及 RouteFence
//! 自带的内置守护内核。看门狗据此判断用户是否切换到了另一个客户端，并在当前客户端
//! 内核停止运行时给出提示。
//!
//! 设计取舍：
//! - **分类规则是纯逻辑**（[`CoreProcessMonitor::classify_command`]），按可执行文件名与
//!   路径片段判定，可在 macOS 上测试。
//! - **进程来源可注入**（[`CoreProcessSource`]）。Swift 版解析 `ps -axo pid=,args=` 的输出；
//!   [`CoreProcessMonitor::parse_ps_output`] 保留了这一解析，供测试与外部输入使用。
//! - **Windows 实现不读取命令行**。读取另一进程的命令行需要访问其地址空间，权限要求高
//!   且不稳定；而分类只依赖可执行文件名和路径，所以 Windows 实现枚举映像路径，并把路径
//!   同时作为 `command` 字段返回。
//! - 内置守护内核的识别沿用 Swift 版的路径特征（`/routeguard/embedded/mihomo`、
//!   `guard-mihomo`），同时补充 Windows 的反斜杠写法与 `RouteFence` 目录名。
//! - **已知局限（仅影响文本输入）**：[`CoreProcessMonitor::parse_ps_output`] 与
//!   [`CoreProcessMonitor::classify_command`] 处理的是命令行文本。macOS 的绝对路径以 `/`
//!   开头，`" /"` 可靠地把带空格的路径与参数分开；Windows 路径以盘符开头，没有这样的分隔点，
//!   纯文本里无法区分"路径中的空格"与"参数前的空格"。因此当一条命令行以不带参数标志的
//!   Windows 路径开头、参数中又提到内核程序时（例如
//!   `C:\Windows\System32\more.com C:\…\mihomo.exe`），它会被误判为内核。
//!   Windows 系统来源不产生这种输入：它直接给出可执行文件的完整路径，不含参数，所以看门狗
//!   的实际巡检不受影响。
//!
//! 公开接口：
//! - [`ClashCoreClientKind`]
//! - [`CoreProcessInfo`]
//! - [`CoreProcessSource`]、[`CoreProcessSourceError`]
//! - [`SystemCoreProcessSource`]
//! - [`CoreProcessMonitor::detect_core_processes`]
//! - [`CoreProcessMonitor::detect_all_core_processes`]
//! - [`CoreProcessMonitor::has_running_external_core`]
//! - [`CoreProcessMonitor::parse_ps_output`]
//! - [`CoreProcessMonitor::classify_command`]

/// 识别到的 Clash / Mihomo 内核进程类别（对应 Swift `ClashCoreClientKind`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClashCoreClientKind {
    FlClash,
    ClashVerge,
    Mihomo,
    RouteGuardEmbedded,
}

/// 识别到的一个内核进程（对应 Swift `CoreProcessInfo`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CoreProcessInfo {
    pub pid: u32,
    /// 进程的命令行；Windows 上为可执行文件完整路径。
    pub command: String,
    pub client_kind: ClashCoreClientKind,
}

impl CoreProcessInfo {
    pub fn new(pid: u32, command: impl Into<String>, client_kind: ClashCoreClientKind) -> Self {
        Self {
            pid,
            command: command.into(),
            client_kind,
        }
    }

    pub fn is_embedded_guardian(&self) -> bool {
        self.client_kind == ClashCoreClientKind::RouteGuardEmbedded
    }
}

/// 进程来源错误。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoreProcessSourceError {
    /// 当前平台未实现进程枚举（非 Windows）。
    Unsupported,
    /// 系统调用失败，附带系统错误码。
    System(i32),
}

impl std::fmt::Display for CoreProcessSourceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported => f.write_str("当前平台不支持进程枚举"),
            Self::System(code) => write!(f, "进程枚举失败（系统错误 {code}）"),
        }
    }
}

impl std::error::Error for CoreProcessSourceError {}

/// 内核进程来源（可注入的系统接口）。
///
/// 返回当前全部活跃进程的 `(PID, 命令行或可执行文件路径)`。
pub trait CoreProcessSource: Send + Sync {
    fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError>;
}

/// 监测外部 Clash / Mihomo 内核进程，严格区分 RouteFence 自带的内置守护内核。
pub struct CoreProcessMonitor<S> {
    source: S,
}

impl<S: CoreProcessSource> CoreProcessMonitor<S> {
    pub fn new(source: S) -> Self {
        Self { source }
    }

    /// 返回外部 Clash / Mihomo 内核进程；`include_embedded` 为真时同时返回内置守护内核。
    /// 按 PID 升序。
    pub fn detect_core_processes(&self, include_embedded: bool) -> Vec<CoreProcessInfo> {
        let Ok(processes) = self.source.processes() else {
            // 与 Swift 版一致：读取进程列表失败时按"未发现"处理，不中断巡检。
            return Vec::new();
        };
        CoreProcessMonitor::<()>::classify_processes(processes, include_embedded)
    }

    /// 返回包含外部客户端与内置守护在内的全部内核进程。
    pub fn detect_all_core_processes(&self) -> Vec<CoreProcessInfo> {
        self.detect_core_processes(true)
    }

    /// 是否检测到至少一个外部 Clash / Mihomo 客户端内核正在运行。
    pub fn has_running_external_core(&self) -> bool {
        !self.detect_core_processes(false).is_empty()
    }
}

// 不依赖进程来源的纯函数：可直接写作 `CoreProcessMonitor::classify_command(..)`，
// 无需构造监视器或指定来源类型。
impl CoreProcessMonitor<()> {
    /// 把 `(PID, 命令行或路径)` 列表分类为内核进程，按 PID 升序。
    pub fn classify_processes(
        processes: Vec<(u32, String)>,
        include_embedded: bool,
    ) -> Vec<CoreProcessInfo> {
        let mut results: Vec<CoreProcessInfo> = processes
            .into_iter()
            .filter(|(pid, _)| *pid > 0)
            .filter_map(|(pid, command)| {
                let kind = Self::classify_command(&command)?;
                if !include_embedded && kind == ClashCoreClientKind::RouteGuardEmbedded {
                    return None;
                }
                Some(CoreProcessInfo::new(pid, command, kind))
            })
            .collect();
        results.sort_by_key(|info| info.pid);
        results
    }

    /// 解析 `ps -axo pid=,args=` 的输出为结构化内核进程列表（对应 Swift 同名方法）。
    pub fn parse_ps_output(output: &str, include_embedded: bool) -> Vec<CoreProcessInfo> {
        let mut processes: Vec<(u32, String)> = Vec::new();
        for raw_line in output.split(['\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}']) {
            let trimmed = raw_line.trim_matches([' ', '\t']);
            if trimmed.is_empty() {
                continue;
            }
            let Some(space_index) = trimmed.find([' ', '\t']) else {
                continue;
            };
            let Ok(pid) = trimmed[..space_index].parse::<i64>() else {
                continue;
            };
            // 对应 Swift `Int32` 解析：超出 32 位有符号范围的值视为无效。
            if pid <= 0 || pid > i32::MAX as i64 {
                continue;
            }
            let command = trimmed[space_index..].trim_matches([' ', '\t']);
            if command.is_empty() {
                continue;
            }
            processes.push((pid as u32, command.to_string()));
        }
        Self::classify_processes(processes, include_embedded)
    }
    /// 识别命令行（或可执行文件路径）对应的内核类型；非内核进程返回 `None`。
    ///
    /// 与 Swift 版的判定顺序一致：内置守护内核优先，其后依次为 FlClash、Clash Verge Rev、
    /// 通用 Mihomo。路径判断同时接受 `/` 与 `\` 两种分隔符。
    pub fn classify_command(command: &str) -> Option<ClashCoreClientKind> {
        let executable = extract_executable_path(command);
        if executable.is_empty() {
            return None;
        }

        let executable_lower = executable.to_lowercase();
        let basename_lower = path_last_component(&executable_lower);
        let command_lower = command.to_lowercase();

        // 1. 优先识别 RouteFence 自带内置守护内核（绝不误判为外部 VPN 内核）
        if basename_lower == "guard-mihomo" || basename_lower == "guard-mihomo.exe" {
            return Some(ClashCoreClientKind::RouteGuardEmbedded);
        }
        if basename_lower == "mihomo" || basename_lower == "mihomo.exe" {
            let is_embedded = contains_any(
                &executable_lower,
                &[
                    "/routeguard/embedded/mihomo",
                    "\\routeguard\\embedded\\mihomo",
                    "/routefence/embedded/mihomo",
                    "\\routefence\\embedded\\mihomo",
                    "routeguard.app/contents/helpers/mihomo",
                    "routefence.app/contents/helpers/mihomo",
                ],
            ) || command_lower.contains("guard-mihomo")
                || executable_lower.contains("routeguard-guardian");
            if is_embedded {
                return Some(ClashCoreClientKind::RouteGuardEmbedded);
            }
        }

        // 2. FlClash 内核
        if basename_lower == "flclashcore" || basename_lower == "flclashcore.exe" {
            return Some(ClashCoreClientKind::FlClash);
        }
        if (basename_lower == "mihomo" || basename_lower == "mihomo.exe")
            && contains_any(
                &executable_lower,
                &["flclash.app", "\\flclash\\", "/flclash/", "com.follow.clash"],
            )
        {
            return Some(ClashCoreClientKind::FlClash);
        }

        // 3. Clash Verge Rev 内核
        if matches!(
            basename_lower,
            "verge-mihomo" | "verge-mihomo.exe" | "verge-mihomo-alpha" | "verge-mihomo-alpha.exe"
        ) || basename_lower == "clash-verge"
            || basename_lower == "clash-verge.exe"
        {
            return Some(ClashCoreClientKind::ClashVerge);
        }
        if (basename_lower == "mihomo" || basename_lower == "mihomo.exe")
            && contains_any(&executable_lower, &["clash verge", "clash-verge"])
        {
            return Some(ClashCoreClientKind::ClashVerge);
        }

        // 4. 通用外部 Mihomo 内核
        if basename_lower == "mihomo" || basename_lower == "mihomo.exe" {
            return Some(ClashCoreClientKind::Mihomo);
        }

        None
    }
}


/// 从命令行中提取可执行文件路径。
///
/// 路径可以包含空格（如 `C:\Program Files\Clash Verge\...`），因此绝对路径在首个参数
/// 处截断，截断位置取 `" -"`、`" /"`、`" \\"`、制表符中最早出现的一个。
fn extract_executable_path(command: &str) -> &str {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return "";
    }
    let is_absolute = trimmed.starts_with('/') || trimmed.starts_with('\\') || has_drive_prefix(trimmed);
    if is_absolute {
        let mut cut = trimmed.len();
        for marker in [" -", " /", " \\", "\t"] {
            if let Some(index) = trimmed.find(marker) {
                cut = cut.min(index);
            }
        }
        trimmed[..cut].trim_matches([' ', '\t'])
    } else {
        match trimmed.find([' ', '\t']) {
            Some(index) => &trimmed[..index],
            None => trimmed,
        }
    }
}

/// 判断文本是否以盘符开关头（`C:\` 或 `C:/`）。
fn has_drive_prefix(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn path_last_component(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or_default()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

/// 当前平台的系统进程来源。
pub struct SystemCoreProcessSource {
    inner: platform::PlatformCoreProcessSource,
}

impl SystemCoreProcessSource {
    /// 构造系统实现。当前平台不支持进程枚举时返回 [`CoreProcessSourceError::Unsupported`]。
    pub fn new() -> Result<Self, CoreProcessSourceError> {
        Ok(Self {
            inner: platform::PlatformCoreProcessSource::new()?,
        })
    }
}

impl CoreProcessSource for SystemCoreProcessSource {
    fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
        self.inner.processes()
    }
}

#[cfg(windows)]
mod platform {
    //! Windows 实现：复用进程控制模块的只读快照枚举，以可执行文件完整路径作为命令行。

    use super::CoreProcessSourceError;
    use crate::watchdog::process_controller::{ProcessController, SystemProcessSnapshotSource};

    pub(super) struct PlatformCoreProcessSource {
        snapshot: SystemProcessSnapshotSource,
    }

    impl PlatformCoreProcessSource {
        pub(super) fn new() -> Result<Self, CoreProcessSourceError> {
            let snapshot = SystemProcessSnapshotSource::new().map_err(|_| CoreProcessSourceError::System(0))?;
            Ok(Self { snapshot })
        }
    }

    impl super::CoreProcessSource for PlatformCoreProcessSource {
        fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
            let processes = ProcessController::running_processes(&self.snapshot)
                .map_err(|_| CoreProcessSourceError::System(0))?;
            Ok(processes
                .into_iter()
                .map(|info| (info.pid, info.executable_path))
                .collect())
        }
    }
}

#[cfg(not(windows))]
mod platform {
    //! 非 Windows 平台：不提供系统实现，调用方得到"不支持"的错误。

    use super::CoreProcessSourceError;

    pub(super) struct PlatformCoreProcessSource;

    impl PlatformCoreProcessSource {
        pub(super) fn new() -> Result<Self, CoreProcessSourceError> {
            Err(CoreProcessSourceError::Unsupported)
        }
    }

    impl super::CoreProcessSource for PlatformCoreProcessSource {
        fn processes(&self) -> Result<Vec<(u32, String)>, CoreProcessSourceError> {
            Err(CoreProcessSourceError::Unsupported)
        }
    }
}
